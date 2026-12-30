import type { SigmaRule } from '../types'
import { loadSigmaRule } from '../sigma/engine'

import sshBrute from './ssh_brute_force.yml?raw'
import spray from './password_spray.yml?raw'
import winBurst from './windows_failed_logon_burst.yml?raw'
import winSpray from './windows_password_spray.yml?raw'
import sshOk from './ssh_success_external.yml?raw'
import sudo from './sudo_sensitive.yml?raw'
import useradd from './linux_new_user.yml?raw'
import privGroup from './linux_priv_group.yml?raw'
import cron from './cron_persistence.yml?raw'
import winUser from './windows_new_user.yml?raw'
import winAdmin from './windows_admin_group.yml?raw'
import logClear from './windows_log_cleared.yml?raw'
import ps from './encoded_powershell.yml?raw'
import sqli from './sqli.yml?raw'
import xss from './xss.yml?raw'
import trav from './path_traversal.yml?raw'
import lfi from './lfi.yml?raw'
import scanner from './scanner_ua.yml?raw'
import shell from './webshell.yml?raw'
import privs from './windows_special_privs.yml?raw'

const RAW = [
  sshBrute,
  spray,
  winBurst,
  winSpray,
  sshOk,
  sudo,
  useradd,
  privGroup,
  cron,
  winUser,
  winAdmin,
  logClear,
  ps,
  sqli,
  xss,
  trav,
  lfi,
  scanner,
  shell,
  privs,
]

export function builtinRules(): SigmaRule[] {
  return RAW.map((raw) => loadSigmaRule(raw, true))
}

export const BUILTIN_RULE_COUNT = RAW.length
