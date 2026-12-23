
uint FUN_140017900(longlong param_1,longlong param_2)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  longlong lVar4;
  int iVar5;
  ulonglong uVar6;
  int iVar7;
  uint uVar8;
  longlong *plVar9;
  uint uVar10;
  
  iVar7 = *(int *)(param_1 + 0x28);
  if (param_2 == 0) {
    iVar7 = iVar7 + -1;
    iVar5 = 0;
LAB_1400179eb:
    uVar2 = 0xffffffff;
    if (iVar5 <= iVar7) {
LAB_140017a00:
      lVar4 = (longlong)iVar5;
      uVar2 = 0xffffffff;
      if (iVar7 - iVar5 != 0) {
        uVar3 = (iVar7 - iVar5) + 1;
        uVar8 = uVar3 & 0xfffffffe;
        plVar9 = (longlong *)(lVar4 * 0x20 + *(longlong *)(param_1 + 0x20) + 0x28);
        uVar2 = 0xffffffff;
        do {
          if (plVar9[-4] == 0) {
            uVar10 = 0;
          }
          else {
            uVar10 = (uint)*(byte *)(plVar9[-4] + 0x10);
          }
          if ((int)uVar2 < (int)uVar10) {
            uVar2 = uVar10;
          }
          if ((*plVar9 != 0) && (uVar10 = (uint)*(byte *)(*plVar9 + 0x10), (int)uVar2 < (int)uVar10)
             ) {
            uVar2 = uVar10;
          }
          lVar4 = lVar4 + 2;
          plVar9 = plVar9 + 8;
          uVar8 = uVar8 - 2;
        } while (uVar8 != 0);
        if ((uVar3 & 1) == 0) {
          return uVar2;
        }
      }
      lVar4 = *(longlong *)(*(longlong *)(param_1 + 0x20) + 8 + lVar4 * 0x20);
      if (lVar4 == 0) {
        uVar3 = 0;
      }
      else {
        uVar3 = (uint)*(byte *)(lVar4 + 0x10);
      }
      if ((int)uVar2 < (int)uVar3) {
        uVar2 = uVar3;
      }
    }
  }
  else {
    uVar2 = 0xffffffff;
    if (0 < iVar7) {
      uVar6 = (ulonglong)(iVar7 - 1);
      plVar9 = (longlong *)(uVar6 * 0x20 + *(longlong *)(param_1 + 0x20));
      do {
        iVar5 = (int)uVar6;
        if (*plVar9 != 0) {
          lVar4 = 0;
          do {
            bVar1 = *(byte *)(*plVar9 + lVar4);
            if (bVar1 == *(byte *)(param_2 + lVar4)) {
              if ((ulonglong)bVar1 == 0) {
                iVar7 = (iVar5 >> 0x1f) + iVar5;
                goto LAB_1400179eb;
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
              if ((ulonglong)bVar1 == 0) {
                iVar5 = 0;
                iVar7 = 0;
                goto LAB_140017a00;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_2 + lVar4)]) break;
            lVar4 = lVar4 + 1;
          } while( true );
        }
        plVar9 = plVar9 + -4;
        uVar6 = (ulonglong)(iVar5 - 1);
      } while (0 < iVar5);
    }
  }
  return uVar2;
}

