
void sqlite3VdbeAddParseSchemaOp
               (long *param_1,undefined4 param_2,undefined8 param_3,undefined2 param_4)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  long lVar4;
  long lVar5;
  long *plVar6;
  ulong uVar7;
  
  sqlite3VdbeAddOp4(param_1,0x93,param_2,0,0,param_3,0xfffffff9);
  if (0 < (int)*(uint *)(param_1 + 0x13)) {
    *(undefined2 *)(param_1[0x12] + (ulong)*(uint *)(param_1 + 0x13) * 0x18 + -0x16) = param_4;
  }
  lVar5 = *param_1;
  uVar1 = *(uint *)(lVar5 + 0x28);
  if (0 < (int)uVar1) {
    uVar3 = *(uint *)(param_1 + 0x1a) | 1;
    if (*(char *)(*(long *)(*(long *)(lVar5 + 0x20) + 8) + 0x11) != '\0') {
      *(uint *)((long)param_1 + 0xd4) = *(uint *)((long)param_1 + 0xd4) | 1;
    }
    if ((uVar1 != 1) && (uVar3 = *(uint *)(param_1 + 0x1a) | 3, uVar1 != 2)) {
      uVar7 = 2;
      plVar6 = (long *)(*(long *)(lVar5 + 0x20) + 0x48);
      do {
        uVar2 = 1 << (ulong)((uint)uVar7 & 0x1f);
        if (*(char *)(*plVar6 + 0x11) != '\0') {
          *(uint *)((long)param_1 + 0xd4) = *(uint *)((long)param_1 + 0xd4) | uVar2;
        }
        uVar7 = uVar7 + 1;
        uVar3 = uVar3 | uVar2;
        plVar6 = plVar6 + 4;
      } while (uVar1 != uVar7);
    }
    *(uint *)(param_1 + 0x1a) = uVar3;
  }
  lVar4 = *(long *)(param_1[3] + 0xa0);
  lVar5 = param_1[3];
  if (lVar4 != 0) {
    lVar5 = lVar4;
  }
  *(undefined1 *)(lVar5 + 0x21) = 1;
  return;
}

