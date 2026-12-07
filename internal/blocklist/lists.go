package blocklist

import "dns-block/internal/config"

// 1. Native Trackers (OS-Level Telemetry — Instant Core + Full HaGeZi GitHub)
var NativeTrackerCores = [config.MaxNativeTrackers][]string{
	// 0: Xiaomi
	{
		"tracking.miui.com", "tracking.intl.miui.com", "data.mistat.xiaomi.com",
		"data.mistat.intl.xiaomi.com", "sdkconfig.ad.xiaomi.com", "sdkconfig.ad.intl.xiaomi.com",
		"api.ad.xiaomi.com", "ad.xiaomi.com", "log.ad.xiaomi.com", "sa.api.intl.miui.com",
	},
	// 1: Samsung
	{
		"samsungads.com", "smetrics.samsung.com", "nmetrics.samsung.com",
		"samsungcloudsolution.com", "samsungcloudsolution.net", "analytics-api.samsunghealthcn.com",
		"gpm.samsungqbe.com", "log-ingestion.samsungacr.com", "acr0.samsungcloudsolution.com",
	},
	// 2: Apple
	{
		"metrics.icloud.com", "metrics.apple.com", "xp.apple.com", "iadsdk.apple.com",
		"advertising.apple.com", "api-adservices.apple.com", "ca.iadsdk.apple.com",
		"securemetrics.apple.com", "supportmetrics.apple.com",
	},
	// 3: Windows & Office
	{
		"telemetry.microsoft.com", "vortex.data.microsoft.com", "settings-win.data.microsoft.com",
		"watson.telemetry.microsoft.com", "oca.telemetry.microsoft.com", "sqm.telemetry.microsoft.com",
		"telecommand.telemetry.microsoft.com", "diagnostics.support.microsoft.com",
		"events.data.microsoft.com", "self.events.data.microsoft.com",
	},
	// 4: Smart TV (LG / Roku)
	{
		"ad.lgappstv.com", "lgad.cjpowercast.com", "ibs.lgappstv.com", "rdx2.lgtvsdp.com",
		"smartclip.net", "smartclip.com", "ads.aimitv.com", "scribe.logs.roku.com",
		"cooper.logs.roku.com", "austin.logs.roku.com", "samsungads.com",
	},
	// 5: Google / Android
	{
		"app-measurement.com", "firebaselogging-pa.googleapis.com", "firebaselogging.googleapis.com",
		"adservice.google.com", "pagead2.googlesyndication.com", "googleads.g.doubleclick.net",
		"crashlyticsreports-pa.googleapis.com", "metrics.gstatic.com",
	},
	// 6: Huawei / Oppo / Vivo
	{
		"metrics.data.hicloud.com", "logservice.hicloud.com", "grs.hicloud.com",
		"adx.ads.oppomobile.com", "ck.ads.oppomobile.com", "data.ads.oppomobile.com",
		"stsdk.vivo.com.cn", "adlog.vivo.com.cn",
	},
}

var NativeTrackerURLs = [config.MaxNativeTrackers]string{
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.xiaomi-onlydomains.txt",
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.samsung-onlydomains.txt",
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.apple-onlydomains.txt",
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.winoffice-onlydomains.txt",
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.lgwebos-onlydomains.txt",
	"",
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.huawei-onlydomains.txt",
}

var NativeTrackerNames = [config.MaxNativeTrackers]string{
	"HaGeZi Nativo: Xiaomi",
	"HaGeZi Nativo: Samsung",
	"HaGeZi Nativo: Apple",
	"HaGeZi Nativo: Windows/Office",
	"HaGeZi Nativo: Smart TV (LG)",
	"Telemetria Android",
	"HaGeZi Nativo: Huawei",
}

// 2. Content Categories (Pornografia, Jogos de Azar, Namoro, Redes Sociais)
var CategoryCores = [config.MaxCategories][]string{
	// 0: Porn
	{
		"pornhub.com", "phncdn.com", "xvideos.com", "xvideos-cdn.com", "xnxx.com", "xnxx-cdn.com",
		"xhamster.com", "xhcdn.com", "redtube.com", "youporn.com", "tube8.com", "spankbang.com",
		"onlyfans.com", "chaturbate.com", "stripchat.com", "livejasmin.com", "bongacams.com",
		"cam4.com", "eporner.com", "brazzers.com", "bangbros.com", "rule34.xxx", "nhentai.net",
		"fatalmodel.com", "photoacompanhantes.com", "skokka.com", "gpguia.net", "privacy.com.br",
		"xv-videos1.com", "txxx.com", "beeg.com", "tnaflix.com", "sex.com", "xv.com",
	},
	// 1: Gambling
	{
		"bet365.com", "bet365.bet.br", "betano.com", "betano.bet.br", "blaze.com", "blaze.bet.br",
		"sportingbet.com", "sportingbet.bet.br", "pixbet.com", "pixbet.bet.br", "1xbet.com",
		"stake.com", "estrelabet.com", "estrelabet.bet.br", "superbet.com", "superbet.bet.br",
		"betfair.com", "betnacional.com", "betnacional.bet.br", "kto.com", "kto.bet.br",
		"novibet.com", "novibet.bet.br", "parimatch.com", "betway.com", "pokerstars.com",
		"888casino.com", "bodog.com", "vaidebet.com", "esportesdasorte.com", "cassinopix.com",
		"bwin.com", "jonbet.com", "brabet.com", "f12.bet", "bet7k.com",
	},
	// 2: Dating
	{
		"tinder.com", "gotinder.com", "tindersparks.com", "bumble.com", "badoo.com", "badoocdn.com",
		"hinge.co", "grindr.com", "grindr.mobi", "okcupid.com", "happn.com", "happn.fr",
		"parperfeito.com.br", "match.com", "pof.com", "meetic.com", "lovoo.com",
		"innercircle.co", "ashleymadison.com", "eharmony.com", "zoosk.com", "boo.world",
		"jaumo.com", "skout.com", "tagged.com", "scruff.com", "hornet.com",
	},
	// 3: Social
	{
		"facebook.com", "fbcdn.net", "fb.com", "instagram.com", "cdninstagram.com",
		"tiktok.com", "tiktokcdn.com", "tiktokv.com", "tiktokv.us", "twitter.com", "x.com",
		"twimg.com", "snapchat.com", "reddit.com", "pinterest.com", "threads.net", "kwai.com",
	},
}

var CategoryURLs = [config.MaxCategories]string{
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling.mini-onlydomains.txt",
	"https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Dating",
	"",
}

var CategoryNames = [config.MaxCategories]string{
	"Categoria: Pornografia (HaGeZi NSFW)",
	"Categoria: Jogos de Azar (HaGeZi)",
	"Categoria: Namoro (Dating)",
	"Categoria: Redes Sociais",
}

// 3. Sites, Apps & Games (20 Instant 1-Click Blocks)
var AppGameCores = [config.MaxAppsGames][]string{
	// 0: TikTok
	{"tiktok.com", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokv.com", "tiktokv.us", "musical.ly", "byteoversea.com", "ibytedtos.com", "ibyteimg.com", "ttwstatic.com"},
	// 1: Facebook
	{"facebook.com", "fbcdn.net", "fb.com", "fb.me", "fbsbx.com", "messenger.com", "facebook.net", "m.me"},
	// 2: Instagram
	{"instagram.com", "cdninstagram.com", "ig.me", "instagr.am"},
	// 3: Twitter / X
	{"twitter.com", "x.com", "twimg.com", "t.co", "twttr.com"},
	// 4: YouTube
	{"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "youtubei.googleapis.com", "yt3.ggpht.com"},
	// 5: WhatsApp
	{"whatsapp.com", "whatsapp.net", "wa.me"},
	// 6: Discord
	{"discord.com", "discordapp.com", "discordapp.net", "discord.gg", "discord.media", "discord.co"},
	// 7: Twitch
	{"twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "ext-twitch.tv"},
	// 8: Netflix
	{"netflix.com", "nflxvideo.net", "nflximg.net", "nflximg.com", "nflxext.com", "nflxso.net"},
	// 9: Reddit
	{"reddit.com", "redd.it", "redditmedia.com", "redditstatic.com", "redditinc.com"},
	// 10: Snapchat
	{"snapchat.com", "sc-cdn.net", "snap-dev.net", "snapkit.co", "snap.com"},
	// 11: Telegram
	{"telegram.org", "t.me", "telegram.me", "tdesktop.com", "telesco.pe"},
	// 12: Roblox
	{"roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com", "rbxtrk.com"},
	// 13: Fortnite
	{"epicgames.com", "fortnite.com", "unrealengine.com", "ol.epicgames.com", "epicgames.dev"},
	// 14: Minecraft
	{"minecraft.net", "mojang.com", "minecraftservices.com", "minecraft-services.net"},
	// 15: Free Fire
	{"garena.com", "garenanow.com", "ff.garena.com", "dl.garena.com", "freefiremobile.com", "garena.sg"},
	// 16: League of Legends
	{"leagueoflegends.com", "riotgames.com", "riotcdn.net", "pvp.net", "rgpub.io"},
	// 17: Steam
	{"steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "steamserver.net", "steam-chat.com"},
	// 18: PlayStation Network
	{"playstation.com", "playstation.net", "sonyentertainmentnetwork.com"},
	// 19: Xbox Live
	{"xboxlive.com", "xbox.com", "xboxab.com", "xboxservices.com"},
}

// BedtimeAppIndices lists entertainment apps blocked during bedtime/study schedules.
var BedtimeAppIndices = []int{0, 1, 2, 4, 6, 7, 8, 12, 13, 14, 15, 16, 17, 18, 19}
