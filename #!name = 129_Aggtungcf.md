#!name = 129_Aggtungcf  
#!desc = YouTube + Spotify + Locket + SoundCloud + Multi App  
#!author = Aggtungcf  
  
[Rule]  
# Chặn QUIC (YouTube ổn định)  
AND,((DOMAIN-SUFFIX,googlevideo.com),(NETWORK,UDP)),REJECT  
AND,((DOMAIN,youtubei.googleapis.com),(NETWORK,UDP)),REJECT  
  
# Giữ engine nhưng không dùng VPN  
FINAL,DIRECT  
  
  
[Header Rewrite]  
^https?://api.revenuecat.com/.+/(receipts$|subscribers/?(.*?)*$) header-del x-revenuecat-etag  
^https?://api.revenuecat.com/.+/(receipts$|subscribers/?(.*?)*$) header-del X-RevenueCat-ETag  
http-request ^https:\/\/(spclient\.wg\.spotify\.com|.*-spclient\.spotify\.com(:443)?)\/user-customization-service\/v1\/customize$ header-del if-none-match  
  
  
[Url Rewrite]  
^https?:\/\/[\w-]+\.googlevideo\.com\/(?!(dclk_video_ads|videoplayback\?)).+&oad _ reject-200  
^https?:\/\/(www|s)\.youtube\.com\/api\/stats\/ads _ reject-200  
^https?:\/\/(www|s)\.youtube\.com\/(pagead|ptracking) _ reject-200  
^https?:\/\/s\.youtube\.com\/api\/stats\/qoe\?adcontext _ reject-200  
(^https?:\/\/[\w-]+\.googlevideo\.com\/(?!dclk_video_ads).+?)&ctier=L(&.+?),ctier,(.+) $1$2$3 302  
  
  
[Script]  
# YouTube  
youtube.request = type=http-request,pattern=^https:\/\/youtubei\.googleapis\.com\/youtubei\/v1\/(browse|next|player|get_watch),requires-body=1,script-path=https://raw.githubusercontent.com/duyvinh09/Module_IOS/main/js/youtube.response.js  
youtube.response = type=http-response,pattern=^https:\/\/youtubei\.googleapis\.com\/youtubei\/v1\/(browse|next|player|search|get_watch),requires-body=1,script-path=https://raw.githubusercontent.com/duyvinh09/Module_IOS/main/js/youtube.response.js  
  
# Spotify  
spotify = type=http-response,pattern=^https:\/\/.*spotify\.com\/,requires-body=1,script-path=https://raw.githubusercontent.com/app2smile/rules/master/js/spotify-proto.js  
  
# SoundCloud  
soundcloud = type=http-response,pattern=https://api-mobile.soundcloud.com/configuration/ios,requires-body=1,script-path=https://raw.githubusercontent.com/duyvinh09/Module_IOS/main/js/SoundCloudGoPlus.js  
  
# Locket  
revenuecat = type=http-response,pattern=^https:\/\/api\.revenuecat\.com\/.+\/(receipts|subscribers),requires-body=1,script-path=https://raw.githubusercontent.com/duyvinh09/Module_IOS/main/js/Locket_DuyVinh09.js  
  
  
[MITM]  
hostname = %APPEND%, *.googlevideo.com, youtubei.googleapis.com, *.youtube.com, *.ytimg.com, api.revenuecat.com, api-mobile.soundcloud.com, *.spotify.com  
