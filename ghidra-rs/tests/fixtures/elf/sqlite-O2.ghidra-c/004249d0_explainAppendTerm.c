
void explainAppendTerm(undefined8 param_1,long param_2,int param_3,int param_4,int param_5,
                      undefined *param_6)

{
  short sVar1;
  size_t sVar2;
  uint uVar3;
  long lVar4;
  int iVar5;
  char *__s;
  
  if (param_5 != 0) {
    sqlite3_str_append(param_1," AND ",5);
  }
  if (param_3 < 2) {
    if (param_3 != 1) goto LAB_00424b14;
  }
  else {
    sqlite3_str_append(param_1,&DAT_004b782a,1);
  }
  lVar4 = (long)param_4 * 2;
  iVar5 = 0;
  while( true ) {
    sVar1 = *(short *)(*(long *)(param_2 + 8) + lVar4);
    if (sVar1 == -2) {
      uVar3 = 6;
      __s = "<expr>";
    }
    else if (sVar1 == -1) {
      uVar3 = 5;
      __s = "rowid";
    }
    else {
      uVar3 = 0;
      __s = *(char **)((long)sVar1 * 0x10 + *(long *)(*(long *)(param_2 + 0x18) + 8));
      if (__s != (char *)0x0) {
        sVar2 = strlen(__s);
        uVar3 = (uint)sVar2 & 0x3fffffff;
      }
    }
    iVar5 = iVar5 + 1;
    sqlite3_str_append(param_1,__s,uVar3);
    if (param_3 <= iVar5) break;
    lVar4 = lVar4 + 2;
    sqlite3_str_append(param_1,&DAT_004b716e,1);
  }
  if (param_3 == 1) {
    sqlite3_str_append(param_1,param_6,1);
  }
  else {
    sqlite3_str_append(param_1,&DAT_004b83ba,1);
    sqlite3_str_append(param_1,param_6,1);
    sqlite3_str_append(param_1,&DAT_004b782a,1);
  }
  iVar5 = 0;
  while( true ) {
    iVar5 = iVar5 + 1;
    sqlite3_str_append(param_1,&DAT_004b7801,1);
    if (param_3 == iVar5) break;
    sqlite3_str_append(param_1,&DAT_004b716e,1);
  }
  if (param_3 == 1) {
    return;
  }
  param_6 = &DAT_004b83ba;
LAB_00424b14:
  sqlite3_str_append(param_1,param_6,1);
  return;
}

