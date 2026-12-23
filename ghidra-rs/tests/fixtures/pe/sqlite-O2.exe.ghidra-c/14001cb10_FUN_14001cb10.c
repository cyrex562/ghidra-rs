
uint FUN_14001cb10(longlong param_1,longlong param_2)

{
  byte bVar1;
  uint uVar2;
  longlong lVar3;
  longlong lVar4;
  int iVar5;
  ulonglong uVar6;
  longlong *plVar7;
  
  if (param_2 == 0) {
    lVar3 = *(longlong *)(param_1 + 0x20);
LAB_14001cbe6:
    uVar6 = 0;
LAB_14001cbf0:
    lVar3 = *(longlong *)(lVar3 + 8 + uVar6 * 0x20);
    if (lVar3 == 0) {
      uVar2 = 0xffffffff;
    }
    else {
      uVar2 = *(ushort *)(*(longlong *)(lVar3 + 8) + 0x28) & 1;
    }
  }
  else {
    uVar2 = 0xffffffff;
    if (0 < *(int *)(param_1 + 0x28)) {
      uVar6 = (ulonglong)(*(int *)(param_1 + 0x28) - 1);
      lVar3 = *(longlong *)(param_1 + 0x20);
      plVar7 = (longlong *)(uVar6 * 0x20 + lVar3);
      do {
        iVar5 = (int)uVar6;
        if (*plVar7 != 0) {
          lVar4 = 0;
          do {
            bVar1 = *(byte *)(*plVar7 + lVar4);
            if (bVar1 == *(byte *)(param_2 + lVar4)) {
              if ((ulonglong)bVar1 == 0) {
                if (iVar5 < 0) {
                  return 0xffffffff;
                }
                goto LAB_14001cbf0;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_2 + lVar4)]) break;
            lVar4 = lVar4 + 1;
          } while( true );
        }
        if (iVar5 == 0) {
          lVar4 = 0;
          do {
            bVar1 = (&DAT_1400ff83a)[lVar4];
            if (bVar1 == *(byte *)(param_2 + lVar4)) {
              if ((ulonglong)bVar1 == 0) goto LAB_14001cbe6;
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_2 + lVar4)]) break;
            lVar4 = lVar4 + 1;
          } while( true );
        }
        plVar7 = plVar7 + -4;
        uVar6 = (ulonglong)(iVar5 - 1);
      } while (0 < iVar5);
    }
  }
  return uVar2;
}

