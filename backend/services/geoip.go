package services

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/geoip2-golang"
)

type GeoIPResult struct {
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code"`
	RegionName  string  `json:"region_name"`
	City        string  `json:"city"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	ISP         string  `json:"isp"`
	Flag        string  `json:"flag"`
}

var (
	geoCache     = make(map[string]GeoIPResult)
	geoCacheMu   sync.RWMutex
	httpClient   = &http.Client{Timeout: 3 * time.Second}
	mmdbReader   *geoip2.Reader
	mmdbOnce     sync.Once
	mmdbLoaded   bool
	mmdbFilePath string
)

func countryCodeToFlag(code string) string {
	if len(code) != 2 {
		return "🌐"
	}
	code = strings.ToUpper(code)
	r1 := rune(code[0]) - 'A' + 0x1F1E6
	r2 := rune(code[1]) - 'A' + 0x1F1E6
	return string([]rune{r1, r2})
}

// InitOfflineGeoIP initializes MaxMind GeoLite2/GeoIP2 database
func InitOfflineGeoIP() {
	mmdbOnce.Do(func() {
		candidatePaths := []string{
			os.Getenv("GEOIP_DB_PATH"),
			"/app/data/GeoLite2-City.mmdb",
			"/app/data/GeoLite2-Country.mmdb",
			"./data/GeoLite2-City.mmdb",
			"../backend/data/GeoLite2-City.mmdb",
			"./backend/data/GeoLite2-City.mmdb",
			"/etc/geoip/GeoLite2-City.mmdb",
		}

		for _, p := range candidatePaths {
			if p == "" {
				continue
			}
			if _, err := os.Stat(p); err == nil {
				reader, err := geoip2.Open(p)
				if err == nil {
					mmdbReader = reader
					mmdbLoaded = true
					mmdbFilePath = p
					log.Printf("🌍 [GeoIP] Successfully loaded offline MaxMind database from: %s", p)
					return
				}
			}
		}
		log.Println("ℹ️ [GeoIP] Offline MMDB not found; using resilient in-memory cache & online API fallback.")
	})
}

// IsOfflineGeoIPLoaded checks if the MMDB file is loaded in memory
func IsOfflineGeoIPLoaded() bool {
	InitOfflineGeoIP()
	return mmdbLoaded
}

// LookupGeoIP resolves IP address geolocation via offline MMDB first, with public API fallback
func LookupGeoIP(ip string) GeoIPResult {
	InitOfflineGeoIP()

	ip = strings.TrimSpace(ip)
	if ip == "" {
		return GeoIPResult{Country: "Vietnam", CountryCode: "VN", City: "Ho Chi Minh", Lat: 10.8231, Lon: 106.6297, Flag: "🇻🇳", ISP: "Local WAF Host"}
	}

	// 1. Check in-memory cache
	geoCacheMu.RLock()
	if cached, found := geoCache[ip]; found {
		geoCacheMu.RUnlock()
		return cached
	}
	geoCacheMu.RUnlock()

	// 2. Private LAN & Localhost IPs -> Local Server (Vietnam)
	if ip == "127.0.0.1" || ip == "::1" || ip == "localhost" {
		res := GeoIPResult{Country: "Localhost", CountryCode: "LOCAL", City: "Loopback", Lat: 10.8231, Lon: 106.6297, Flag: "🏠", ISP: "Internal Loopback"}
		saveCache(ip, res)
		return res
	}

	if strings.HasPrefix(ip, "192.168.") || strings.HasPrefix(ip, "10.") || strings.HasPrefix(ip, "172.16.") || strings.HasPrefix(ip, "172.17.") || strings.HasPrefix(ip, "172.18.") {
		res := GeoIPResult{Country: "Vietnam", CountryCode: "VN", City: "Ho Chi Minh City", Lat: 10.8231, Lon: 106.6297, Flag: "🇻🇳", ISP: "Enterprise Local Network"}
		saveCache(ip, res)
		return res
	}

	// 3. Fast-Path: Offline MaxMind GeoLite2/GeoIP2 Reader (< 0.05ms)
	parsedIP := net.ParseIP(ip)
	if parsedIP != nil && mmdbLoaded && mmdbReader != nil {
		record, err := mmdbReader.City(parsedIP)
		if err == nil && record != nil && record.Country.IsoCode != "" {
			countryName := record.Country.Names["en"]
			if countryName == "" {
				countryName = record.Country.IsoCode
			}
			cityName := record.City.Names["en"]
			if cityName == "" {
				cityName = countryName
			}
			regionName := ""
			if len(record.Subdivisions) > 0 {
				regionName = record.Subdivisions[0].Names["en"]
			}

			res := GeoIPResult{
				Country:     countryName,
				CountryCode: record.Country.IsoCode,
				RegionName:  regionName,
				City:        cityName,
				Lat:         record.Location.Latitude,
				Lon:         record.Location.Longitude,
				ISP:         "MaxMind Geolocation Engine",
				Flag:        countryCodeToFlag(record.Country.IsoCode),
			}
			saveCache(ip, res)
			return res
		}
	}

	// 4. Online API Fallback (ip-api.com) when internet is available
	url := fmt.Sprintf("http://ip-api.com/json/%s?fields=status,country,countryCode,regionName,city,lat,lon,isp,query", ip)
	resp, err := httpClient.Get(url)
	if err == nil && resp.StatusCode == http.StatusOK {
		var apiData struct {
			Status      string  `json:"status"`
			Country     string  `json:"country"`
			CountryCode string  `json:"countryCode"`
			RegionName  string  `json:"regionName"`
			City        string  `json:"city"`
			Lat         float64 `json:"lat"`
			Lon         float64 `json:"lon"`
			ISP         string  `json:"isp"`
		}
		if jsonErr := json.NewDecoder(resp.Body).Decode(&apiData); jsonErr == nil && apiData.Status == "success" {
			resp.Body.Close()
			res := GeoIPResult{
				Country:     apiData.Country,
				CountryCode: apiData.CountryCode,
				RegionName:  apiData.RegionName,
				City:        apiData.City,
				Lat:         apiData.Lat,
				Lon:         apiData.Lon,
				ISP:         apiData.ISP,
				Flag:        countryCodeToFlag(apiData.CountryCode),
			}
			saveCache(ip, res)
			return res
		}
		resp.Body.Close()
	}

	// 5. Ultimate Fallback Default
	fallback := GeoIPResult{Country: "Vietnam", CountryCode: "VN", City: "Ho Chi Minh", Lat: 10.8231, Lon: 106.6297, Flag: "🇻🇳", ISP: "Internet Gateway"}
	saveCache(ip, fallback)
	return fallback
}

func saveCache(ip string, res GeoIPResult) {
	geoCacheMu.Lock()
	defer geoCacheMu.Unlock()
	geoCache[ip] = res
}
