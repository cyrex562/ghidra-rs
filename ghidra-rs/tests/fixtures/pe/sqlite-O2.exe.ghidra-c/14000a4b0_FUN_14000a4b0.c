
undefined8 FUN_14000a4b0(longlong *param_1,longlong param_2,longlong param_3)

{
  byte bVar1;
  int iVar2;
  undefined8 uVar3;
  longlong lVar4;
  longlong lVar5;
  ulonglong uVar6;
  longlong *plVar7;
  longlong local_1c0;
  longlong *local_1b8 [2];
  uint local_1a8;
  
  if ((param_3 != 0) && (0 < *(int *)(param_2 + 0x28))) {
    uVar6 = (ulonglong)(*(int *)(param_2 + 0x28) - 1);
    lVar4 = *(longlong *)(param_2 + 0x20);
    plVar7 = (longlong *)(uVar6 * 0x20 + lVar4);
    do {
      iVar2 = (int)uVar6;
      if (*plVar7 != 0) {
        lVar5 = 0;
        do {
          bVar1 = *(byte *)(*plVar7 + lVar5);
          if (bVar1 == *(byte *)(param_3 + lVar5)) {
            if ((ulonglong)bVar1 == 0) {
              if (iVar2 != 1) {
                if (-1 < iVar2) goto LAB_14000a71f;
                goto LAB_14000a61c;
              }
              FUN_1400d1de0((undefined1 (*) [16])local_1b8,0,0x188);
              local_1c0 = param_2;
              uVar3 = FUN_140020ab0(&local_1c0);
              if ((int)uVar3 != 0) {
                FUN_14000a390(param_1,local_1a8,0x1400fd3c2);
                if (local_1b8[0] == (longlong *)0x0) goto LAB_14000a6b3;
                if (param_1 != (longlong *)0x0) {
                  if (param_1[0x60] != 0) {
                    FUN_14001cf80((longlong)param_1,(ulonglong)local_1b8[0]);
                    goto LAB_14000a6b3;
                  }
                  if (local_1b8[0] < (longlong *)param_1[0x3e]) {
                    if ((longlong *)param_1[0x3c] <= local_1b8[0]) {
                      *local_1b8[0] = param_1[0x3b];
                      param_1[0x3b] = (longlong)local_1b8[0];
                      goto LAB_14000a6b3;
                    }
                    if ((longlong *)param_1[0x3d] <= local_1b8[0]) {
                      *local_1b8[0] = param_1[0x39];
                      param_1[0x39] = (longlong)local_1b8[0];
                      goto LAB_14000a6b3;
                    }
                  }
                }
                if (DAT_14011ca28 != 0) {
                  iVar2 = (*DAT_14011ca60)(local_1b8[0]);
                  DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
                  DAT_14011e7e8 = DAT_14011e7e8 + -1;
                }
                (*DAT_14011ca50)(local_1b8[0]);
LAB_14000a6b3:
                FUN_1400123c0(&local_1c0);
                return 0;
              }
              if (local_1b8[0] != (longlong *)0x0) {
                if (param_1 == (longlong *)0x0) {
LAB_14000a6e0:
                  if (DAT_14011ca28 != 0) {
                    iVar2 = (*DAT_14011ca60)(local_1b8[0]);
                    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
                    DAT_14011e7e8 = DAT_14011e7e8 + -1;
                  }
                  (*DAT_14011ca50)(local_1b8[0]);
                }
                else if (param_1[0x60] == 0) {
                  if ((longlong *)param_1[0x3e] <= local_1b8[0]) goto LAB_14000a6e0;
                  if (local_1b8[0] < (longlong *)param_1[0x3c]) {
                    if (local_1b8[0] < (longlong *)param_1[0x3d]) goto LAB_14000a6e0;
                    *local_1b8[0] = param_1[0x39];
                    param_1[0x39] = (longlong)local_1b8[0];
                  }
                  else {
                    *local_1b8[0] = param_1[0x3b];
                    param_1[0x3b] = (longlong)local_1b8[0];
                  }
                }
                else {
                  FUN_14001cf80((longlong)param_1,(ulonglong)local_1b8[0]);
                }
              }
              FUN_1400123c0(&local_1c0);
              lVar4 = *(longlong *)(param_2 + 0x20);
              uVar6 = 1;
              goto LAB_14000a71f;
            }
          }
          else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_3 + lVar5)]) break;
          lVar5 = lVar5 + 1;
        } while( true );
      }
      if (iVar2 == 0) {
        lVar5 = 0;
        do {
          bVar1 = (&DAT_1400ff83a)[lVar5];
          if (bVar1 == *(byte *)(param_3 + lVar5)) {
            if ((ulonglong)bVar1 == 0) {
              uVar6 = 0;
LAB_14000a71f:
              return *(undefined8 *)(lVar4 + 8 + uVar6 * 0x20);
            }
          }
          else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_3 + lVar5)]) break;
          lVar5 = lVar5 + 1;
        } while( true );
      }
      plVar7 = plVar7 + -4;
      uVar6 = (ulonglong)(iVar2 - 1);
    } while (0 < iVar2);
  }
LAB_14000a61c:
  FUN_14000a390(param_1,1,0x1400fe64f);
  return 0;
}

