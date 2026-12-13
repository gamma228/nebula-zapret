-- Nebula Core Lua Module (nebula-core.lua)
-- Авторское расширение для Умного Оркестратора Nebula:
--   1. nebula_hostkey(desync) — умная группировка CDN-субдоменов (googlevideo.com, ytimg.com,
--      discordapp.net, discord.media, ttvnw.net, cloudflare.com, steamstatic.com и др.),
--      чтобы найденный рабочий рецепт мгновенно применялся ко всем серверам сервиса,
--      а не переобучался заново на каждом rr1---sn-*.googlevideo.com.
--   2. nebula_circular(ctx, desync) — обёртка умной ротации с понятной структурированной
--      телеметрией [NEBULA-ORCH] по конкретному домену для живого монитора в интерфейсе Nebula.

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
	"cdnjs.cloudflare.com",
	"ttvnw.net",
	"jtvnw.net",
	"twitch.tv",
	"steamstatic.com",
	"steamcontent.com",
	"steampowered.com",
	"steamcommunity.com",
	"rbxcdn.com",
	"roblox.com",
	"cdninstagram.com",
	"instagram.com",
	"twimg.com",
	"scdn.co",
	"sndcdn.com",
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

-- Умный генератор ключа хоста для оркестратора Nebula.
-- Группирует субдомены крупных CDN в единое семейство, иначе использует standard_hostkey.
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

-- Умный оркестратор Nebula (поверх движка circular):
-- запоминает рабочий рецепт на семейство доменов и отправляет структурированные события
-- [NEBULA-ORCH] для живого монитора доменов в окне Nebula.
function nebula_circular(ctx, desync)
	orchestrate(ctx, desync)

	if not desync.track then
		DLOG_ERR("nebula_circular: conntrack is missing")
		return
	end

	-- Подставляем наш умный генератор ключа по умолчанию
	if not desync.arg.hostkey then
		desync.arg.hostkey = "nebula_hostkey"
	end

	local hrec = automate_host_record(desync)
	if not hrec then
		return
	end

	-- Подсчёт числа стратегий 1..N в плане
	if not hrec.ctstrategy then
		local uniq = {}
		local n
		for _, instance in pairs(desync.plan) do
			if instance.arg.strategy then
				n = tonumber(instance.arg.strategy)
				if not n or n < 1 then
					error("nebula_circular: invalid strategy '" .. tostring(instance.arg.strategy) .. "'")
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
			error("nebula_circular: strategy numbers must be 1..N without gaps")
		end
		hrec.ctstrategy = count
	end

	if hrec.ctstrategy == 0 then
		error("nebula_circular: no strategy=N instances found")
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
		local prevFails = hrec.failure_counter or 0
		if automate_failure_check(desync, hrec, crec) then
			local oldS = hrec.nstrategy
			hrec.nstrategy = (hrec.nstrategy % hrec.ctstrategy) + 1
			DLOG("[NEBULA-ORCH] ROTATE host=" .. hostLabel .. " from=" .. oldS .. " to=" .. hrec.nstrategy)
		elseif (not wasChecked) and crec.nocheck and (hrec.failure_counter or 0) == 0 and prevFails >= 0 then
			if not hrec.nebula_locked_strategy or hrec.nebula_locked_strategy ~= hrec.nstrategy then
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

DLOG("[NEBULA-ORCH] nebula-core.lua loaded (CDN families: " .. #NEBULA_CDN_FAMILIES .. ")")
