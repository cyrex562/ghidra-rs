
ulong sqlite3BtreeRowCountEst(char *param_1)

{
  long *plVar1;
  long lVar2;
  ulong uVar3;
  long *plVar4;
  ulong uVar5;
  long lVar6;
  ulong uVar7;
  ulong uVar8;
  
  if ((*param_1 == '\0') && (*(char *)(*(long *)(param_1 + 0x88) + 8) != '\0')) {
    uVar5 = (ulong)param_1[0x54];
    uVar3 = (ulong)*(ushort *)(*(long *)(param_1 + 0x88) + 0x18);
    if (0 < (long)uVar5) {
      if (param_1[0x54] == '\x01') {
        uVar7 = 0;
      }
      else {
        uVar7 = uVar5 & 0x7e;
        plVar4 = (long *)(param_1 + 0x98);
        lVar6 = 1;
        uVar8 = uVar5 & 0x7e;
        do {
          plVar1 = plVar4 + -1;
          lVar2 = *plVar4;
          uVar8 = uVar8 - 2;
          plVar4 = plVar4 + 2;
          uVar3 = uVar3 * *(ushort *)(*plVar1 + 0x18);
          lVar6 = lVar6 * (ulong)*(ushort *)(lVar2 + 0x18);
        } while (uVar8 != 0);
        uVar3 = lVar6 * uVar3;
        if (uVar7 == uVar5) {
          return uVar3;
        }
      }
      lVar6 = uVar5 - uVar7;
      plVar4 = (long *)(param_1 + uVar7 * 8 + 0x90);
      do {
        lVar6 = lVar6 + -1;
        uVar3 = uVar3 * *(ushort *)(*plVar4 + 0x18);
        plVar4 = plVar4 + 1;
      } while (lVar6 != 0);
    }
  }
  else {
    uVar3 = 0xffffffffffffffff;
  }
  return uVar3;
}

