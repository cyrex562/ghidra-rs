
void sqlite3WhereSplit(long param_1,char *param_2,char param_3)

{
  char *pcVar1;
  
  while (pcVar1 = param_2, param_2 != (char *)0x0) {
    while ((*(uint *)(pcVar1 + 4) & 0x41000) != 0) {
      if ((*(uint *)(pcVar1 + 4) & 0x40000) == 0) {
        pcVar1 = *(char **)(pcVar1 + 0x10);
      }
      else {
        pcVar1 = *(char **)(*(long *)(pcVar1 + 0x20) + 8);
      }
      if (pcVar1 == (char *)0x0) goto LAB_00417039;
    }
    *(char *)(param_1 + 0x10) = param_3;
    if (*pcVar1 != param_3) {
      whereClauseInsert(param_1,param_2,0);
      return;
    }
    sqlite3WhereSplit(param_1,*(undefined8 *)(pcVar1 + 0x10));
    param_2 = *(char **)(pcVar1 + 0x18);
  }
LAB_00417039:
  *(char *)(param_1 + 0x10) = param_3;
  return;
}

