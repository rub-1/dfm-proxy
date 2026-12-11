def pac():
    return ('function FindProxyForURL(url,host){'
            'host=(host||"").toLowerCase();'
            'var P="PROXY %s:%d; DIRECT";'
            'if(isPlainHostName(host)||host==="localhost"||shExpMatch(host,"127.*")||'
            'shExpMatch(host,"10.*")||shExpMatch(host,"192.168.*")||shExpMatch(host,"172.*"))return "DIRECT";'
            'var H=["cdn.df.qq.com","gcloudcdn.qq.com","tcdnos.com"];'
            'for(var i=0;i<H.length;i++){if(host===H[i])return P;}'
            'var S=["dfm.qq.com","garena.com","garenanow.com","garena.live","garenanow.net"];'
            'for(var j=0;j<S.length;j++){var s=S[j];'
            'if(host===s||host.slice(-(s.length+1))==="."+s)return P;}'
            'return "DIRECT";}' % (ME, PORT))
