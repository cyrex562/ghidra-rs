
void errlogFunc(undefined8 param_1,undefined8 param_2,undefined8 *param_3)

{
  long lVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  
  lVar1 = param_3[1];
  uVar3 = 0;
  if (lVar1 != 0) {
    if (((~*(ushort *)(lVar1 + 8) & 0x202) == 0) && (*(char *)(lVar1 + 10) == '\x01')) {
      uVar3 = *(undefined8 *)(lVar1 + 0x10);
    }
    else if ((*(ushort *)(lVar1 + 8) & 1) == 0) {
      uVar3 = valueToText(lVar1,1);
    }
    else {
      uVar3 = 0;
    }
  }
  uVar2 = sqlite3VdbeIntValue(*param_3);
  sqlite3_log(uVar2,&DAT_004b7643,uVar3);
  return;
}

