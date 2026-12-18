var fs = require('fs');
var net = require('net');
var path = require('path');

fs.existsSync = fs.existsSync || path.existsSync;

var utils = require('./utils');
const compact = require('./compact');
var fsWatcher = require('./fsWatcher');
var async = require('async');

const log = require('../../net2/logger.js')(__filename)

var watcherName = 'dataWatcher';

var geodatadir;

if (typeof global.geodatadir === 'undefined') {
    geodatadir = path.join(__dirname, '/../data/');
} else {
    geodatadir = global.geodatadir;
}

var dataFiles = {
    city: path.join(geodatadir, 'geoip-city.dat'),
    city6: path.join(geodatadir, 'geoip-city6.dat'),
    cityNames: path.join(geodatadir, 'geoip-city-names.dat'),
    country: path.join(geodatadir, 'geoip-country.dat'),
    country6: path.join(geodatadir, 'geoip-country6.dat'),
    countryCompact: path.join(geodatadir, 'geoip-country.compact.dat'),
    country6Compact: path.join(geodatadir, 'geoip-country6.compact.dat')
};

var privateRange4 = [
    [utils.aton4('10.0.0.0'), utils.aton4('10.255.255.255')],
    [utils.aton4('172.16.0.0'), utils.aton4('172.31.255.255')],
    [utils.aton4('192.168.0.0'), utils.aton4('192.168.255.255')],
    [utils.aton4('169.254.0.0'), utils.aton4('169.254.255.255')],
    [utils.aton4('127.0.0.0'), utils.aton4('127.255.255.255')],
];

var privateRange6 = [
    [utils.aton6('fd00::'), utils.aton6('fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')],
    [utils.aton6('fe80::'), utils.aton6('febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff')],
];

var conf4 = {
    // a table in the layout of compact.js; when set, the fields below are not used
    compact: null,
    firstIP: null,
    lastIP: null,
    lastLine: 0,
    locationBuffer: null,
    locationRecordSize: 88,
    mainBuffer: null,
    recordSize: 24
};

var conf6 = {
    compact: null,
    firstIP: null,
    lastIP: null,
    lastLine: 0,
    mainBuffer: null,
    recordSize: 48
};

//copy original configs
var cache4 = JSON.parse(JSON.stringify(conf4));
var cache6 = JSON.parse(JSON.stringify(conf6));

var RECORD_SIZE = 10;
var RECORD_SIZE6 = 34;

function lookup4(ip) {
    var fline = 0;
    var floor = cache4.lastIP;
    var cline = cache4.lastLine;
    var ceil = cache4.firstIP;
    var line;
    var locId;

    var buffer = cache4.mainBuffer;
    var locBuffer = cache4.locationBuffer;
    var privateRange = privateRange4;
    var recordSize = cache4.recordSize;
    var locRecordSize = cache4.locationRecordSize;

    var i;

    var geodata = {
        range: [],
        country: '',
        region: '',
        eu: '',
        timezone: '',
        city: '',
        ll: [0, 0]
    };

    // outside IPv4 range
    if (!cache4.compact && (ip > cache4.lastIP || ip < cache4.firstIP)) {
        return null;
    }

    // private IP
    for (i = 0; i < privateRange.length; i++) {
        if (ip >= privateRange[i][0] && ip <= privateRange[i][1]) {
            return null;
        }
    }

    if (cache4.compact) {
        return compact.lookup4(cache4.compact, ip);
    }

    do {
        line = Math.round((cline - fline) / 2) + fline;
        floor = buffer.readUInt32BE(line * recordSize);
        ceil = buffer.readUInt32BE((line * recordSize) + 4);

        if (floor <= ip && ceil >= ip) {
            geodata.range = [floor, ceil];

            if (recordSize === RECORD_SIZE) {
                geodata.country = buffer.toString('utf8', (line * recordSize) + 8, (line * recordSize) + 10);
            } else {
                locId = buffer.readUInt32BE((line * recordSize) + 8);

                geodata.country = locBuffer.toString('utf8', (locId * locRecordSize) + 0, (locId * locRecordSize) + 2).replace(/\u0000.*/, '');
                geodata.region = locBuffer.toString('utf8', (locId * locRecordSize) + 2, (locId * locRecordSize) + 5).replace(/\u0000.*/, '');
                geodata.metro = locBuffer.readInt32BE((locId * locRecordSize) + 5);
                geodata.ll[0] = buffer.readInt32BE((line * recordSize) + 12) / 10000;//latitude
                geodata.ll[1] = buffer.readInt32BE((line * recordSize) + 16) / 10000; //longitude
                geodata.area = buffer.readUInt32BE((line * recordSize) + 20); //longitude
                geodata.eu = locBuffer.toString('utf8', (locId * locRecordSize) + 9, (locId * locRecordSize) + 10).replace(/\u0000.*/, '');
                geodata.timezone = locBuffer.toString('utf8', (locId * locRecordSize) + 10, (locId * locRecordSize) + 42).replace(/\u0000.*/, '');
                geodata.city = locBuffer.toString('utf8', (locId * locRecordSize) + 42, (locId * locRecordSize) + locRecordSize).replace(/\u0000.*/, '');
            }

            return geodata;
        } else if (fline === cline) {
            return null;
        } else if (fline === (cline - 1)) {
            if (line === fline) {
                fline = cline;
            } else {
                cline = fline;
            }
        } else if (floor > ip) {
            cline = line;
        } else if (ceil < ip) {
            fline = line;
        }
    } while (1);
}

function readip6(line, offset) {
  const ip = [];

  for (let ii = 0; ii < 4; ii++) {
    ip.push(cache6.mainBuffer.readUInt32BE((line * cache6.recordSize) + (offset * 16) + (ii * 4)));
  }

  return ip;
}

function lookup6(ip) {
    var buffer = cache6.mainBuffer;
    var recordSize = cache6.recordSize;
    var locBuffer = cache4.locationBuffer;
    var locRecordSize = cache4.locationRecordSize;

    var geodata = {
        range: [],
        country: '',
        region: '',
        city: '',
        ll: [0, 0]
    };

    var fline = 0;
    var floor = cache6.lastIP;
    var cline = cache6.lastLine;
    var ceil = cache6.firstIP;
    var line;
    var locId;

    if (!cache6.compact && (utils.cmp6(ip, cache6.lastIP) > 0 || utils.cmp6(ip, cache6.firstIP) < 0)) {
        return null;
    }

    for (let i = 0; i < privateRange6.length; i++) {
      if (utils.cmp6(ip, privateRange6[i][0]) >= 0 && utils.cmp6(ip, privateRange6[i][1]) <= 0) {
        return null;
      }
    }

    if (cache6.compact) {
        return compact.lookup6(cache6.compact, ip);
    }

    do {
        line = Math.round((cline - fline) / 2) + fline;
        floor = readip6(line, 0);
        ceil = readip6(line, 1);

        if (utils.cmp6(floor, ip) <= 0 && utils.cmp6(ceil, ip) >= 0) {
            geodata.range = [floor, ceil]

            if (recordSize === RECORD_SIZE6) {
                geodata.country = buffer.toString('utf8', (line * recordSize) + 32, (line * recordSize) + 34).replace(/\u0000.*/, '');
            } else {
                locId = buffer.readUInt32BE((line * recordSize) + 32);

                geodata.country = locBuffer.toString('utf8', (locId * locRecordSize) + 0, (locId * locRecordSize) + 2).replace(/\u0000.*/, '');
                geodata.region = locBuffer.toString('utf8', (locId * locRecordSize) + 2, (locId * locRecordSize) + 5).replace(/\u0000.*/, '');
                geodata.metro = locBuffer.readInt32BE((locId * locRecordSize) + 5);
                geodata.ll[0] = buffer.readInt32BE((line * recordSize) + 36) / 10000;//latitude
                geodata.ll[1] = buffer.readInt32BE((line * recordSize) + 40) / 10000; //longitude
                geodata.area = buffer.readUInt32BE((line * recordSize) + 44); //area
                geodata.eu = locBuffer.toString('utf8', (locId * locRecordSize) + 9, (locId * locRecordSize) + 10).replace(/\u0000.*/, '');
                geodata.timezone = locBuffer.toString('utf8', (locId * locRecordSize) + 10, (locId * locRecordSize) + 42).replace(/\u0000.*/, '');
                geodata.city = locBuffer.toString('utf8', (locId * locRecordSize) + 42, (locId * locRecordSize) + locRecordSize).replace(/\u0000.*/, '');
            }
            // We do not currently have detailed region/city info for IPv6, but finally have coords
            return geodata;
        } else if (fline === cline) {
            return null;
        } else if (fline === (cline - 1)) {
            if (line === fline) {
                fline = cline;
            } else {
                cline = fline;
            }
        } else if (utils.cmp6(floor, ip) > 0) {
            cline = line;
        } else if (utils.cmp6(ceil, ip) < 0) {
            fline = line;
        }
    } while (1);
}

function get4mapped(ip) {
    var ipv6 = ip.toUpperCase();
    var v6prefixes = ['0:0:0:0:0:FFFF:', '::FFFF:'];
    for (var i = 0; i < v6prefixes.length; i++) {
        var v6prefix = v6prefixes[i];
        if (ipv6.indexOf(v6prefix) == 0) {
            return ipv6.substring(v6prefix.length);
        }
    }
    return null;
}

function preload(callback) {
    var datFile;
    var datSize;
    var asyncCache = JSON.parse(JSON.stringify(conf4));

    //when the preload function receives a callback, do the task asynchronously
    if (typeof arguments[0] === 'function') {
        async.series([
            function (cb) {
                async.series([
                    function (cb2) {
                        fs.open(dataFiles.cityNames, 'r', function (err, file) {
                            datFile = file;
                            cb2(err);
                        });
                    },
                    function (cb2) {
                        fs.fstat(datFile, function (err, stats) {
                            datSize = stats.size;
                            asyncCache.locationBuffer = Buffer.alloc(datSize);
                            cb2(err);
                        });
                    },
                    function (cb2) {
                        fs.read(datFile, asyncCache.locationBuffer, 0, datSize, 0, cb2);
                    },
                    function (cb2) {
                        fs.close(datFile, cb2);
                    },
                    function (cb2) {
                        fs.open(dataFiles.city, 'r', function (err, file) {
                            datFile = file;
                            cb2(err);
                        });
                    },
                    function (cb2) {
                        fs.fstat(datFile, function (err, stats) {
                            datSize = stats.size;
                            cb2(err);
                        });
                    }
                ], function (err) {
                    if (err) {
                        if (err.code !== 'ENOENT' && err.code !== 'EBADF') {
                            throw err;
                        }

                        fs.open(dataFiles.country, 'r', function (err, file) {
                            if (err) {
                                cb(err);
                            } else {
                                datFile = file;
                                fs.fstat(datFile, function (err, stats) {
                                    datSize = stats.size;
                                    asyncCache.recordSize = RECORD_SIZE;

                                    cb();
                                });
                            }
                        });

                    } else {
                        cb();
                    }
                });
            },
            function () {
                asyncCache.mainBuffer = Buffer.alloc(datSize);

                async.series([
                    function (cb2) {
                        fs.read(datFile, asyncCache.mainBuffer, 0, datSize, 0, cb2);
                    },
                    function (cb2) {
                        fs.close(datFile, cb2);
                    }
                ], function (err) {
                    if (err) {
                        //keep old cache
                    } else {
                        asyncCache.lastLine = Math.trunc(datSize / asyncCache.recordSize) - 1;
                        asyncCache.lastIP = asyncCache.mainBuffer.readUInt32BE((asyncCache.lastLine * asyncCache.recordSize) + 4);
                        asyncCache.firstIP = asyncCache.mainBuffer.readUInt32BE(0);
                        cache4 = asyncCache;
                    }
                    callback(err);
                });
            }
        ]);
    } else {
        // the compact table CountryIntelPlugin converts the download into is used whenever it is there
        if (fs.existsSync(dataFiles.countryCompact)) {
            cache4.compact = compact.parse(fs.readFileSync(dataFiles.countryCompact), 4);
            cache4.mainBuffer = null;
            cache4.locationBuffer = null;
            log.info('loaded v4', dataFiles.countryCompact);
            return;
        }

        let filePath
        try {
            datFile = fs.openSync(dataFiles.cityNames, 'r');
            datSize = fs.fstatSync(datFile).size;

            if (datSize === 0) {
                throw {
                    code: 'EMPTY_FILE'
                };
            }

            cache4.locationBuffer = Buffer.alloc(datSize);
            fs.readSync(datFile, cache4.locationBuffer, 0, datSize, 0);
            fs.closeSync(datFile);

            datFile = fs.openSync(dataFiles.city, 'r');
            datSize = fs.fstatSync(datFile).size;
            filePath = dataFiles.city
        } catch (err) {
            if (err.code !== 'ENOENT' && err.code !== 'EBADF' && err.code !== 'EMPTY_FILE') {
                throw err;
            }

            datFile = fs.openSync(dataFiles.country, 'r');
            datSize = fs.fstatSync(datFile).size;
            cache4.recordSize = RECORD_SIZE;
            filePath = dataFiles.country
        }

        cache4.mainBuffer = Buffer.alloc(datSize);
        fs.readSync(datFile, cache4.mainBuffer, 0, datSize, 0);

        fs.closeSync(datFile);

        cache4.compact = null;
        log.info('loaded v4', filePath)
        cache4.lastLine = Math.trunc(datSize / cache4.recordSize) - 1;
        cache4.lastIP = cache4.mainBuffer.readUInt32BE((cache4.lastLine * cache4.recordSize) + 4);
        cache4.firstIP = cache4.mainBuffer.readUInt32BE(0);
    }
}

function preload6(callback) {
    var datFile;
    var datSize;
    var asyncCache6 = JSON.parse(JSON.stringify(conf6));

    //when the preload function receives a callback, do the task asynchronously
    if (typeof arguments[0] === 'function') {
        async.series([
            function (cb) {
                async.series([
                    function (cb2) {
                        fs.open(dataFiles.city6, 'r', function (err, file) {
                            datFile = file;
                            cb2(err);
                        });
                    },
                    function (cb2) {
                        fs.fstat(datFile, function (err, stats) {
                            datSize = stats.size;
                            cb2(err);
                        });
                    }
                ], function (err) {
                    if (err) {
                        if (err.code !== 'ENOENT' && err.code !== 'EBADF') {
                            throw err;
                        }

                        fs.open(dataFiles.country6, 'r', function (err, file) {
                            if (err) {
                                cb(err);
                            } else {
                                datFile = file;
                                fs.fstat(datFile, function (err, stats) {
                                    datSize = stats.size;
                                    asyncCache6.recordSize = RECORD_SIZE6;

                                    cb();
                                });
                            }
                        });
                    } else {
                        cb();
                    }
                });
            },
            function () {
                asyncCache6.mainBuffer = Buffer.alloc(datSize);

                async.series([
                    function (cb2) {
                        fs.read(datFile, asyncCache6.mainBuffer, 0, datSize, 0, cb2);
                    },
                    function (cb2) {
                        fs.close(datFile, cb2);
                    }
                ], function (err) {
                    if (err) {
                        //keep old cache
                    } else {
                        asyncCache6.lastLine = Math.trunc(datSize / asyncCache6.recordSize) - 1;
                        cache6 = asyncCache6;
                        cache6.lastIP = readip6(cache6.lastLine, 1);
                        cache6.firstIP = readip6(0, 0);
                    }
                    callback(err);
                });
            }
        ]);
    } else {
        if (fs.existsSync(dataFiles.country6Compact)) {
            // the old table is collected first for the same reason as below
            cache6.compact = null;
            cache6.mainBuffer = null;
            if (global.gc) global.gc();
            cache6.compact = compact.parse(fs.readFileSync(dataFiles.country6Compact), 6);
            log.info('loaded v6', dataFiles.country6Compact);
            return;
        }

        let filePath
        try {
            datFile = fs.openSync(dataFiles.city6, 'r');
            datSize = fs.fstatSync(datFile).size;

            if (datSize === 0) {
                throw {
                    code: 'EMPTY_FILE'
                };
            }
            filePath = dataFiles.city6
        } catch (err) {
            if (err.code !== 'ENOENT' && err.code !== 'EBADF' && err.code !== 'EMPTY_FILE') {
                throw err;
            }

            datFile = fs.openSync(dataFiles.country6, 'r');
            datSize = fs.fstatSync(datFile).size;
            cache6.recordSize = RECORD_SIZE6;
            filePath = dataFiles.country6
        }

        // the old table is collected before the new one is allocated, so a reload never holds two copies of the
        // largest table; no lookup can see the gap, as nothing between here and the reassignment yields.
        // One collection also frees an IPv4 table replaced just before, as reloadDataSync() does.
        // A plain one is enough on Node 12 and 24: the table is a Buffer, outside the V8 heap pages
        // that only util.gc()'s costlier last-resort collection hands back on Node 24
        cache6.compact = null;
        cache6.mainBuffer = null;
        if (global.gc) global.gc();
        cache6.mainBuffer = Buffer.alloc(datSize);
        fs.readSync(datFile, cache6.mainBuffer, 0, datSize, 0);

        fs.closeSync(datFile);

        log.info('loaded v6', filePath)
        cache6.lastLine = Math.trunc(datSize / cache6.recordSize) - 1;
        cache6.lastIP = readip6(cache6.lastLine, 1);
        cache6.firstIP = readip6(0, 0);
    }
}

module.exports = {
    cmp: utils.cmp,

    lookup: function (ip) {
        if (!ip) {
            return null;
        } else if (typeof ip === 'number') {
            return lookup4(ip);
        } else if (net.isIP(ip) === 4) {
            return lookup4(utils.aton4(ip));
        } else if (net.isIP(ip) === 6) {
            var ipv4 = get4mapped(ip);
            if (ipv4) {
                return lookup4(utils.aton4(ipv4));
            } else {
                return lookup6(utils.aton6(ip));
            }
        }

        return null;
    },

    pretty: function (n) {
        if (typeof n === 'string') {
            return n;
        } else if (typeof n === 'number') {
            return utils.ntoa4(n);
        } else if (n instanceof Array) {
            return utils.ntoa6(n);
        }

        return n;
    },

    // Start watching for data updates. The watcher waits one minute for file transfer to
    // completete before triggering the callback.
    startWatchingDataUpdate: function (callback) {
        fsWatcher.makeFsWatchFilter(watcherName, geodatadir, 60 * 1000, function () {
            //Reload data
            async.series([
                function (cb) {
                    preload(cb);
                },
                function (cb) {
                    preload6(cb);
                }
            ], callback);
        });
    },

    // Stop watching for data updates.
    stopWatchingDataUpdate: function () {
        fsWatcher.stopWatching(watcherName);
    },

    //clear data
    clear: function () {
        cache4 = JSON.parse(JSON.stringify(conf4));
        cache6 = JSON.parse(JSON.stringify(conf6));
    },

    // Reload data synchronously
    reloadDataSync: function (type) {
        switch (type) {
            case "ipv4": preload(); break;
            case "ipv6": preload6(); break;
            default: preload(); preload6(); break;
        }
    },

    // Reload data asynchronously
    reloadData: function (callback) {
        //Reload data
        async.series([
            function (cb) {
                preload(cb);
            },
            function (cb) {
                preload6(cb);
            }
        ], callback);
    },

    // Dynamic update geodatadir
    updateGeodatadir: function (dir) {
        dataFiles = {
            city: path.join(dir, 'geoip-city.dat'),
            city6: path.join(dir, 'geoip-city6.dat'),
            cityNames: path.join(dir, 'geoip-city-names.dat'),
            country: path.join(dir, 'geoip-country.dat'),
            country6: path.join(dir, 'geoip-country6.dat'),
            countryCompact: path.join(dir, 'geoip-country.compact.dat'),
            country6Compact: path.join(dir, 'geoip-country6.compact.dat')
        };
    }
};
try {
    preload();
    preload6();
} catch (e) {
    console.log("preload geo data error", e)
}
