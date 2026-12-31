-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- GeoIP 库文件落盘工具：临时文件命名与原子替换（下载、上传共用）。

local lfs = require "lfs"

local COPY_CHUNK_SIZE = 65536

local _M = {}

function _M.ensure_dir(path)
    if not path or path == '' or lfs.attributes(path, "mode") == "directory" then
        return true
    end
    local parent = path:match('^(.*)[/\\][^/\\]+$')
    if parent and parent ~= '' and lfs.attributes(parent, "mode") ~= "directory" then
        local ok, err = _M.ensure_dir(parent)
        if not ok then
            return false, err
        end
    end
    local ok, err = lfs.mkdir(path)
    if not ok and lfs.attributes(path, "mode") ~= "directory" then
        return false, err
    end
    return true
end

function _M.temp_path(target_path, tag)
    return target_path .. '.' .. tostring(tag) .. '.' .. tostring(ngx.worker.pid())
        .. '.' .. tostring(math.floor(ngx.now() * 1000)) .. '.tmp'
end

local function copy_file(src_path, dst_path)
    local src, open_err = io.open(src_path, "rb")
    if not src then
        return false, open_err
    end
    local dst, dst_err = io.open(dst_path, "wb")
    if not dst then
        src:close()
        return false, dst_err
    end
    local copy_err
    while true do
        local chunk = src:read(COPY_CHUNK_SIZE)
        if not chunk then
            break
        end
        local written, write_err = dst:write(chunk)
        if not written then
            copy_err = write_err
            break
        end
    end
    src:close()
    local flushed, flush_err = dst:flush()
    dst:close()
    if copy_err or not flushed then
        return false, copy_err or flush_err
    end
    return true
end

-- 原子替换：先备份原文件，任何失败路径都尝试恢复，避免删掉旧库后 rename 失败导致库丢失。
-- Windows 下已加载的 xdb 会阻塞 rename/delete，退回“备份后原地覆盖”，随后 reload 生效。
function _M.replace_file(temp_path, target_path)
    local ok = os.rename(temp_path, target_path)
    if ok then
        return true
    end

    local target_exists = lfs.attributes(target_path) ~= nil
    if not target_exists then
        -- 目标不存在但 rename 失败（常见于跨分区）：直接复制临时文件
        local copied, copy_err = copy_file(temp_path, target_path)
        if not copied then
            os.remove(target_path)
            return false, copy_err
        end
        os.remove(temp_path)
        return true
    end

    local backup_path = target_path .. '.bak.' .. tostring(ngx.worker.pid())
        .. '.' .. tostring(math.floor(ngx.now() * 1000))
    local backup_err
    local moved_backup = os.rename(target_path, backup_path)
    if not moved_backup then
        -- 目标被占用（Windows）时无法 rename，先读取备份再原地覆盖
        moved_backup, backup_err = copy_file(target_path, backup_path)
        if not moved_backup then
            return false, "备份原库文件失败: " .. tostring(backup_err)
        end
    end

    local replace_err
    ok = os.rename(temp_path, target_path)
    if not ok then
        -- 跨分区或目标占位导致 rename 失败：复制临时文件覆盖目标
        ok, replace_err = copy_file(temp_path, target_path)
    end
    if not ok then
        -- 回滚到备份：优先 rename；备份是复制而来时 rename 会失败，再复制回去
        os.remove(target_path)
        if not os.rename(backup_path, target_path) then
            local restored = copy_file(backup_path, target_path)
            if restored then
                os.remove(backup_path)
            else
                -- 回滚复制也失败时保留备份文件，避免旧库丢失
                return false, (replace_err or "替换库文件失败") .. "；回滚备份保留于 " .. backup_path
            end
        end
        os.remove(temp_path)
        return false, replace_err or "替换库文件失败"
    end

    os.remove(backup_path)
    os.remove(temp_path)
    return true
end

return _M
