
void renameColumnParseError
               (undefined8 *param_1,char *param_2,long param_3,long param_4,long param_5)

{
  undefined8 uVar1;
  undefined8 uVar2;
  char *pcVar3;
  
  uVar1 = 0;
  if (param_3 != 0) {
    if (((~*(ushort *)(param_3 + 8) & 0x202) == 0) && (*(char *)(param_3 + 10) == '\x01')) {
      uVar1 = *(undefined8 *)(param_3 + 0x10);
    }
    else if ((*(ushort *)(param_3 + 8) & 1) == 0) {
      uVar1 = valueToText(param_3,1);
    }
    else {
      uVar1 = 0;
    }
  }
  uVar2 = 0;
  if (param_4 != 0) {
    if (((~*(ushort *)(param_4 + 8) & 0x202) == 0) && (*(char *)(param_4 + 10) == '\x01')) {
      uVar2 = *(undefined8 *)(param_4 + 0x10);
    }
    else if ((*(ushort *)(param_4 + 8) & 1) == 0) {
      uVar2 = valueToText(param_4,1);
    }
    else {
      uVar2 = 0;
    }
  }
  pcVar3 = "";
  if (*param_2 != '\0') {
    pcVar3 = " ";
  }
  uVar1 = sqlite3_mprintf("error in %s %s%s%s: %s",uVar1,uVar2,pcVar3,param_2,
                          *(undefined8 *)(param_5 + 8));
  *(undefined4 *)((long)param_1 + 0x24) = 1;
  sqlite3VdbeMemSetStr(*param_1,uVar1,0xffffffffffffffff,1,0xffffffffffffffff);
  sqlite3_free(uVar1);
  return;
}

