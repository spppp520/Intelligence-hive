// WebSocket 連接
let ws = null;

function initWebSocket() {
    ws = new WebSocket(`ws://${window.location.hostname}:8000/ws`);
    ws.onopen = () => {
        console.log('WebSocket 已連線');
    };
    ws.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);
            handleWebSocketMessage(data);
        } catch (e) {
            console.error('WebSocket 訊息解析失敗:', e, event.data);
        }
    };
    ws.onerror = (error) => {
        console.error('WebSocket 錯誤:', error);
    };
    ws.onclose = () => {
        console.log('WebSocket 已斷線，5秒後重連');
        setTimeout(initWebSocket, 5000);
    };
}

document.addEventListener('DOMContentLoaded', () => {
    initWebSocket();
    loadInitialData();
});

// 加載初始數據
async function loadInitialData() {
    try {
        // 取得統計數據
        const statsRes = await fetch('/statistics');
        const statsText = await statsRes.text();
        let stats = null;
        try {
            stats = JSON.parse(statsText);
            updateStatistics(stats);
        } catch (jsonError) {
            console.error('統計數據不是有效 JSON:', statsText);
            document.getElementById('todayAttacks').textContent = 'API 錯誤';
            document.getElementById('activeHoneypots').textContent = '-';
            document.getElementById('highThreats').textContent = '-';
        }

        // 取得最近攻擊列表
        const sessionsRes = await fetch('/sessions?limit=10');
        const sessionsText = await sessionsRes.text();
        try {
            const sessions = JSON.parse(sessionsText);
            updateAttackTable(sessions);
        } catch (jsonError) {
            console.error('攻擊列表不是有效 JSON:', sessionsText);
        }
    } catch (error) {
        console.error('加載初始數據時出錯:', error);
        document.getElementById('todayAttacks').textContent = 'API 連線失敗';
        document.getElementById('activeHoneypots').textContent = '-';
        document.getElementById('highThreats').textContent = '-';
    }
}

// 更新統計數字
function updateStatistics(stats) {
    // 兼容新格式
    if (stats.session_summary) {
        document.getElementById('todayAttacks').textContent = stats.session_summary.today_attacks ?? '-';
        document.getElementById('activeHoneypots').textContent = stats.session_summary.total_sessions ?? '-';
        document.getElementById('highThreats').textContent = stats.session_summary.total_requests ?? '-';
    } else {
        document.getElementById('todayAttacks').textContent = stats.todayAttacks ?? '-';
        document.getElementById('activeHoneypots').textContent = stats.activeHoneypots ?? '-';
        document.getElementById('highThreats').textContent = stats.highThreats ?? '-';
    }

    // 額外統計區塊渲染
    let extraHtml = '';
    if (stats.attack_types) {
        extraHtml += '<h6 class="mt-3">攻擊類型統計</h6><ul>';
        for (const [type, count] of Object.entries(stats.attack_types)) {
            extraHtml += `<li>${type}：${count}</li>`;
        }
        extraHtml += '</ul>';
    }
    if (stats.attack_origins) {
        extraHtml += '<h6 class="mt-3">來源國家</h6><ul>';
        for (const [country, count] of Object.entries(stats.attack_origins)) {
            extraHtml += `<li>${country}：${count}</li>`;
        }
        extraHtml += '</ul>';
    }
    if (stats.attack_metrics) {
        extraHtml += '<h6 class="mt-3">平均指標</h6><ul>';
        for (const [key, value] of Object.entries(stats.attack_metrics)) {
            extraHtml += `<li>${key}：${value}</li>`;
        }
        extraHtml += '</ul>';
    }
    // 顯示在統計卡片下方
    const statCard = document.querySelector('.card-body');
    if (statCard) {
        let base = statCard.querySelector('.stat-item:last-child');
        if (base) {
            base.insertAdjacentHTML('afterend', `<div id="extraStats">${extraHtml}</div>`);
        }
    }
}

// 更新攻擊列表
function updateAttackTable(attacks) {
    const tbody = document.getElementById('attacksTableBody');
    const newRows = attacks.map(attack => `
        <tr class="attack-row" data-attack-id="${attack.id}">
            <td>${formatDateTime(attack.timestamp)}</td>
            <td>${attack.sourceIP}</td>
            <td>${attack.attackType}</td>
            <td class="threat-${attack.threatLevel ? attack.threatLevel.toLowerCase() : ''}">${attack.threatLevel || ''}</td>
            <td>${attack.honeypotId || ''}</td>
            <td>
                <button class="btn btn-sm btn-outline-primary" onclick="showAttackDetails('${attack.id}')">查看詳情</button>
            </td>
        </tr>
    `).join('');
    tbody.innerHTML = newRows + tbody.innerHTML;
    // 保持最新的 100 條記錄
    const rows = tbody.getElementsByTagName('tr');
    while (rows.length > 100) {
        tbody.removeChild(rows[rows.length - 1]);
    }
}

// 處理 WebSocket 消息
function handleWebSocketMessage(message) {
    switch (message.type) {
        case 'attack':
            if (message.data) {
                updateAttackTable([message.data]);
            }
            break;
        case 'statistics':
            updateStatistics(message.data);
            break;
        default:
            console.log('未知 WebSocket 訊息類型:', message.type, message);
    }
}

function formatDateTime(dateStr) {
    if (!dateStr) return '未知';
    try {
        const date = new Date(dateStr);
        return date.toLocaleString('zh-TW', {
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        });
    } catch (e) {
        return dateStr;
    }
}

function showAttackDetails(id) {
    // 這裡僅顯示 id，實際可根據 id 查詢詳細資料
    const content = document.getElementById('attackDetailContent');
    content.innerHTML = `<div>攻擊 ID：${id}</div>`;
    const modal = new bootstrap.Modal(document.getElementById('attackDetailModal'));
    modal.show();
}

// 格式化日期時間
function formatDateTime(dateStr) {
    if (!dateStr) return '未知';
    try {
        const date = new Date(dateStr);
        return date.toLocaleString('zh-TW', {
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        });
    } catch (e) {
        console.error('日期格式化錯誤:', e);
        return dateStr;
    }
}

// 計算威脅等級
function calculateThreatLevel(attack) {
    let score = 0;
    
    // 根據請求頻率評分
    if (attack.requests_in_second > 10) score += 3;
    else if (attack.requests_in_second > 5) score += 2;
    else if (attack.requests_in_second > 1) score += 1;

    // 根據攻擊類型評分
    const criticalAttacks = ['sqli', 'rce', 'traversal', 'xss'];
    attack.attack_types.forEach(type => {
        if (criticalAttacks.includes(type.toLowerCase())) score += 3;
    });

    // 根據隱藏鏈接訪問評分
    if (attack.hidden_links > 0) score += 2;

    // 根據分數返回威脅等級
    if (score >= 7) return '高';
    if (score >= 4) return '中';
    return '低';
}

// 獲取威脅等級的 CSS 類
function getThreatClass(level) {
    switch (level) {
        case '高': return 'bg-danger';
        case '中': return 'bg-warning';
        case '低': return 'bg-success';
        default: return 'bg-secondary';
    }
}

// 顯示攻擊詳情
function showAttackDetails(attack) {
    const content = document.getElementById('attackDetailContent');

    content.innerHTML = `
        <div class="attack-details">
            <div class="row">
                <div class="col-md-6">
                    <h6>基本信息</h6>
                    <p><strong>會話 ID：</strong> ${attack.sess_uuid}</p>
                    <p><strong>攻擊源 IP：</strong> ${attack.peer_ip}</p>
                    <p><strong>端口：</strong> ${attack.peer_port || '未知'}</p>
                    <p><strong>開始時間：</strong> ${formatDateTime(attack.start_time)}</p>
                    <p><strong>結束時間：</strong> ${attack.end_time ? formatDateTime(attack.end_time) : '進行中'}</p>
                </div>
                <div class="col-md-6">
                    <h6>攻擊特徵</h6>
                    <p><strong>攻擊類型：</strong> ${attack.attack_types.join(', ')}</p>
                    <p><strong>每秒請求數：</strong> ${attack.requests_in_second}</p>
                    <p><strong>請求間隔：</strong> ${attack.approx_time_between_requests.toFixed(2)}秒</p>
                    <p><strong>錯誤次數：</strong> ${attack.errors}</p>
                    <p><strong>隱藏鏈接訪問：</strong> ${attack.hidden_links}</p>
                </div>
            </div>
            <div class="row mt-3">
                <div class="col-12">
                    <h6>瀏覽器信息</h6>
                    <p><strong>User Agent：</strong> ${attack.user_agent || '未知'}</p>
                    <p><strong>Referer：</strong> ${attack.referer || '無'}</p>
                </div>
            </div>
            ${attack.cookies && Object.keys(attack.cookies).length > 0 ? `
                <div class="row mt-3">
                    <div class="col-12">
                        <h6>Cookie 信息</h6>
                        <pre>${JSON.stringify(attack.cookies, null, 2)}</pre>
                    </div>
                </div>
            ` : ''}
            ${attack.location ? `
                <div class="row mt-3">
                    <div class="col-12">
                        <h6>地理位置信息</h6>
                        <p><strong>國家：</strong> ${attack.location.country || '未知'}</p>
                        <p><strong>城市：</strong> ${attack.location.city || '未知'}</p>
                        ${attack.location.latitude && attack.location.longitude ? `
                            <p><strong>坐標：</strong> ${attack.location.latitude}, ${attack.location.longitude}</p>
                        ` : ''}
                    </div>
                </div>
            ` : ''}
        </div>
    `;

    const modal = new bootstrap.Modal(document.getElementById('attackDetailModal'));
    modal.show();
}