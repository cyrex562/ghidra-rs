
ulong btreeRestoreCursorPosition(char *param_1)

{
  code *pcVar1;
  int iVar2;
  ulong uVar3;
  long lVar4;
  int local_24;
  
  pcVar1 = DAT_011186d8;
  local_24 = 0;
  if (*param_1 == '\x04') {
    return (ulong)*(uint *)(param_1 + 4);
  }
  *param_1 = '\x01';
  if ((pcVar1 != (code *)0x0) && (iVar2 = (*pcVar1)(0x19a), iVar2 != 0)) {
    return 10;
  }
  uVar3 = btreeMoveto(param_1,*(undefined8 *)(param_1 + 0x18),*(undefined8 *)(param_1 + 0x48),0,
                      &local_24);
  if ((int)uVar3 != 0) {
    return uVar3;
  }
  lVar4 = *(long *)(param_1 + 0x18);
  if (lVar4 != 0) {
    if (sqlite3Config != 0) {
      iVar2 = (*DAT_01118580)(lVar4);
      sqlite3Stat = sqlite3Stat - iVar2;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar4);
  }
  param_1[0x18] = '\0';
  param_1[0x19] = '\0';
  param_1[0x1a] = '\0';
  param_1[0x1b] = '\0';
  param_1[0x1c] = '\0';
  param_1[0x1d] = '\0';
  param_1[0x1e] = '\0';
  param_1[0x1f] = '\0';
  if (local_24 == 0) {
    if (*(int *)(param_1 + 4) == 0) {
      return 0;
    }
  }
  else {
    *(int *)(param_1 + 4) = local_24;
  }
  if (*param_1 == '\0') {
    *param_1 = '\x02';
    return 0;
  }
  return 0;
}

