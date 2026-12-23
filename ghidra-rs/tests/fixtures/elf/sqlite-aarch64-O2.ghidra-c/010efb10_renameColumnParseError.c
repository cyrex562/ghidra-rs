
void renameColumnParseError
               (undefined8 *param_1,char *param_2,long param_3,long param_4,long param_5)

{
  char *pcVar1;
  int iVar2;
  long lVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  
  if (param_3 == 0) {
LAB_010efb7c:
    uVar4 = 0;
  }
  else if ((((*(ushort *)(param_3 + 8) ^ 0xffff) & 0x202) == 0) &&
          (*(char *)(param_3 + 10) == '\x01')) {
    uVar4 = *(undefined8 *)(param_3 + 0x10);
  }
  else {
    if ((*(ushort *)(param_3 + 8) & 1) != 0) goto LAB_010efb7c;
    uVar4 = valueToText(param_3,1);
  }
  if (param_4 != 0) {
    if ((((*(ushort *)(param_4 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(param_4 + 10) == '\x01'))
    {
      uVar5 = *(undefined8 *)(param_4 + 0x10);
      goto LAB_010efbcc;
    }
    if ((*(ushort *)(param_4 + 8) & 1) == 0) {
      uVar5 = valueToText(param_4,1);
      goto LAB_010efbcc;
    }
  }
  uVar5 = 0;
LAB_010efbcc:
  pcVar1 = "";
  if (*param_2 != '\0') {
    pcVar1 = " ";
  }
  lVar3 = sqlite3_mprintf("error in %s %s%s%s: %s",uVar4,uVar5,pcVar1,param_2,
                          *(undefined8 *)(param_5 + 8));
  *(undefined4 *)((long)param_1 + 0x24) = 1;
  sqlite3VdbeMemSetStr(*param_1,lVar3,0xffffffffffffffff,1,0xffffffffffffffff);
  if (lVar3 == 0) {
    return;
  }
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(lVar3);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x010efc78. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(lVar3);
  return;
}

