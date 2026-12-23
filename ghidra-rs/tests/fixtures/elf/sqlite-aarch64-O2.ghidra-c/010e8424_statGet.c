
void statGet(undefined8 param_1,undefined8 param_2,undefined8 *param_3)

{
  ulong uVar1;
  long lVar2;
  ulong uVar3;
  long lVar4;
  undefined8 local_50;
  undefined8 uStack_48;
  undefined4 local_40;
  int iStack_3c;
  undefined4 local_38;
  undefined2 local_34;
  
  lVar2 = sqlite3_value_blob(*param_3);
  local_34 = 0;
  local_50 = 0;
  uStack_48 = 0;
  iStack_3c = *(int *)(lVar2 + 0x18) * 100 + 100;
  local_38 = 0;
  local_40 = 0;
  lVar4 = 0xc;
  if (*(char *)(lVar2 + 0x1c) != '\0') {
    lVar4 = 8;
  }
  sqlite3_str_appendf(&local_50,&DAT_01001197,*(undefined4 *)(lVar2 + lVar4));
  if (0 < *(int *)(lVar2 + 0x18)) {
    lVar4 = 0;
    do {
      uVar3 = (ulong)(*(int *)(*(long *)(lVar2 + 0x28) + lVar4 * 4) + 1);
      uVar1 = 0;
      if (uVar3 != 0) {
        uVar1 = ((uVar3 + *(uint *)(lVar2 + 0xc)) - 1) / uVar3;
      }
      sqlite3_str_appendf(&local_50,&DAT_01001196,uVar1);
      lVar4 = lVar4 + 1;
    } while (lVar4 < *(int *)(lVar2 + 0x18));
  }
  sqlite3ResultStrAccum(param_1,&local_50);
  return;
}

