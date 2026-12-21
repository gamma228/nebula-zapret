-- Nebula Adaptive Orchestrator (nebula-core.lua)
-- Фирменный самообучающийся оркестратор Nebula для WinDivert / winws2:
--   1. nebula_hostkey(desync) — объединяет субдомены 29 крупных CDN-семейств
--      (googlevideo.com, ytimg.com, discord.media, discordapp.net, ttvnw.net,
--      cloudflare.com, steamstatic.com, rbxcdn.com и др.) в один ключ обучения.
--   2. nebula_orchestrator(ctx, desync) — адаптивный выбор рецептов с рейтингом
--      побед/отказов (score) для каждого семейства доменов:
--      - при успехе закрепляет рецепт (LOCK) и повышает его доверие;
--      - при сбое DPI (RST, ретрансмит, редирект, UDP-дроп) понижает рейтинг
--        текущего рецепта и выбирает следующий лучший рецепт в кольце;
--      - отправляет [NEBULA-ORCH] события с именем домена в интерфейс Nebula.

local NEBULA_CDN_FAMILIES = {
	"googlevideo.com",
	"ytimg.com",
	"ggpht.com",
	"youtube.com",
	"youtubei.googleapis.com",
	"discord.com",
	"discordapp.com",
	"discordapp.net",
	"discord.media",
	"discordcdn.com",
	"cloudflare.com",
	"cloudflare.net",
	"cdnjs.cloudflare.com",
	"r2.cloudflarestorage.com",
	"r2.dev",
	"cloudfront.net",
	"fastly.net",
	"ttvnw.net",
	"jtvnw.net",
	"twitch.tv",
	"steamstatic.com",
	"steamcontent.com",
	"steampowered.com",
	"steamcommunity.com",
	"rbxcdn.com",
	"roblox.com",
	"rbxtrk.com",
	"rbxinfra.net",
	"vrchat.com",
	"vrchat.cloud",
	"cdninstagram.com",
	"instagram.com",
	"twimg.com",
	"spotify.com",
	"scdn.co",
	"spotifycdn.com",
	"soundcloud.com",
	"sndcdn.com",
	"soundcloud.cloud",
	"oaiusercontent.com",
	"oaistatic.com",
	"githubusercontent.com"
}

local function nebula_normalize_host(host)
	if not host or host == "" then
		return nil
	end
	local lower = string.lower(host)
	for _, family in ipairs(NEBULA_CDN_FAMILIES) do
		if lower == family then
			return family
		end
		local suffix = "." .. family
		if #lower > #suffix and string.sub(lower, -#suffix) == suffix then
			return family
		end
	end
	return lower
end

-- Умный ключ хоста Nebula с группировкой CDN-семейств
function nebula_hostkey(desync)
	if desync and desync.track and desync.track.hostname then
		local grouped = nebula_normalize_host(desync.track.hostname)
		if grouped then
			return grouped
		end
	end
	if type(standard_hostkey) == "function" then
		return standard_hostkey(desync)
	end
	return nil
end

-- Выбирает следующий лучший рецепт по адаптивному рейтингу (наименьшее число отказов / наивысший score)
local function nebula_pick_next_strategy(hrec)
	local total = hrec.ctstrategy
	local current = hrec.nstrategy or 1
	if not hrec.nebula_scores then
		hrec.nebula_scores = {}
	end
	-- Понижаем рейтинг провалившегося рецепта
	hrec.nebula_scores[current] = (hrec.nebula_scores[current] or 0) - 2

	local bestIdx = (current % total) + 1
	local bestScore = -999999

	-- Ищем среди остальных рецептов (начиная со следующего по порядку) вариант с лучшим рейтингом
	for step = 1, total - 1 do
		local candidate = ((current - 1 + step) % total) + 1
		local score = hrec.nebula_scores[candidate] or 0
		if score > bestScore then
			bestScore = score
			bestIdx = candidate
		end
	end

	return bestIdx
end

-- Главная функция адаптивного оркестратора Nebula
function nebula_orchestrator(ctx, desync)
	orchestrate(ctx, desync)

	if not desync.track then
		DLOG_ERR("nebula_orchestrator: conntrack is missing")
		return
	end

	if not desync.arg.hostkey then
		desync.arg.hostkey = "nebula_hostkey"
	end

	local hrec = automate_host_record(desync)
	if not hrec then
		return
	end

	if not hrec.ctstrategy then
		local uniq = {}
		local n
		for _, instance in pairs(desync.plan) do
			if instance.arg.strategy then
				n = tonumber(instance.arg.strategy)
				if not n or n < 1 then
					error("nebula_orchestrator: invalid strategy '" .. tostring(instance.arg.strategy) .. "'")
				end
				uniq[n] = true
				if instance.arg.final then
					hrec.final = n
				end
			end
		end
		local count = 0
		for _ in pairs(uniq) do
			count = count + 1
		end
		if count ~= #uniq then
			error("nebula_orchestrator: strategy numbers must be 1..N without gaps")
		end
		hrec.ctstrategy = count
		hrec.nebula_scores = {}
	end

	if hrec.ctstrategy == 0 then
		error("nebula_orchestrator: no strategy=N instances found")
	end

	local hostLabel = (desync.track and desync.track.hostname and nebula_normalize_host(desync.track.hostname)) or "unknown"

	if not hrec.nstrategy then
		hrec.nstrategy = 1
		DLOG("[NEBULA-ORCH] INIT host=" .. hostLabel .. " strategy=1")
	end

	local verdict = VERDICT_PASS
	if hrec.final ~= hrec.nstrategy then
		local crec = automate_conn_record(desync)
		local wasChecked = crec.nocheck
		if automate_failure_check(desync, hrec, crec) then
			local oldS = hrec.nstrategy
			hrec.nstrategy = nebula_pick_next_strategy(hrec)
			hrec.nebula_locked_strategy = nil
			DLOG("[NEBULA-ORCH] ROTATE host=" .. hostLabel .. " from=" .. oldS .. " to=" .. hrec.nstrategy)
		elseif (not wasChecked) and crec.nocheck and (hrec.failure_counter or 0) == 0 then
			if not hrec.nebula_scores then
				hrec.nebula_scores = {}
			end
			hrec.nebula_scores[hrec.nstrategy] = math.min(10, (hrec.nebula_scores[hrec.nstrategy] or 0) + 1)
			if hrec.nebula_locked_strategy ~= hrec.nstrategy then
				hrec.nebula_locked_strategy = hrec.nstrategy
				DLOG("[NEBULA-ORCH] LOCK host=" .. hostLabel .. " strategy=" .. hrec.nstrategy)
			end
		end
	end

	while true do
		local instance = plan_instance_pop(desync)
		if not instance then break end
		if instance.arg.strategy and tonumber(instance.arg.strategy) == hrec.nstrategy then
			verdict = plan_instance_execute(desync, verdict, instance)
		end
	end

	return verdict
end

-- Алиас обратной совместимости для пользовательских пресетов
nebula_circular = nebula_orchestrator

DLOG("[NEBULA-ORCH] Nebula Adaptive Orchestrator loaded (CDN families: " .. #NEBULA_CDN_FAMILIES .. ")")
