
void FUN_1400b2250(longlong *param_1,longlong *param_2,uint param_3,int *param_4,uint param_5,
                  longlong param_6,uint param_7,int param_8,undefined4 param_9)

{
  byte bVar1;
  longlong *plVar2;
  longlong *plVar3;
  undefined1 (*pauVar4) [16];
  int iVar5;
  longlong lVar6;
  ulonglong uVar7;
  longlong lVar8;
  ushort uVar9;
  
  if (param_2 != (longlong *)0x0) {
    do {
      if (((param_3 == *(byte *)(param_2 + 2)) ||
          (((*(char *)((longlong)param_2 + 0x12) != '\0' && (param_3 == 0x80)) &&
           (*(byte *)(param_2 + 2) == 0x7e)))) && (param_5 == *(byte *)((longlong)param_2 + 0x11)))
      {
        if ((param_4 == (int *)0x0) || (plVar2 = (longlong *)param_2[4], plVar2 == (longlong *)0x0))
        {
LAB_1400b2370:
          if (*(char *)((longlong)param_2 + 0x12) == '\0') {
            plVar2 = (longlong *)param_1[2];
            plVar3 = (longlong *)param_1[0x14];
            if (plVar2 == (longlong *)0x0) {
              if ((plVar3 == (longlong *)0x0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
                *(undefined1 *)((longlong)param_1 + 0x23) = 1;
              }
              plVar2 = FUN_1400119b0(param_1);
              plVar3 = (longlong *)param_1[0x14];
            }
            if (plVar3 == (longlong *)0x0) {
              plVar3 = param_1;
            }
            for (pauVar4 = (undefined1 (*) [16])plVar3[0x2e]; pauVar4 != (undefined1 (*) [16])0x0;
                pauVar4 = *(undefined1 (**) [16])(*pauVar4 + 8)) {
              if ((*(longlong **)*pauVar4 == param_2) && (*(int *)(pauVar4[1] + 8) == param_8))
              goto LAB_1400b242b;
            }
            pauVar4 = FUN_1400b3730(param_1,param_2,(undefined *)param_6,
                                    (ulonglong *)(ulonglong)(uint)param_8);
            if (pauVar4 != (undefined1 (*) [16])0x0) {
LAB_1400b242b:
              if (*param_2 == 0) {
                uVar9 = 0;
              }
              else {
                uVar9 = (ushort)((*(byte *)(*param_1 + 0x31) & 0x20) == 0);
              }
              iVar5 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar5;
              FUN_140073cc0(plVar2,0x2f,param_7,param_9,iVar5,*(longlong **)pauVar4[1],0xfffffffc);
              if (0 < (longlong)(int)plVar2[0x13]) {
                *(ushort *)(plVar2[0x12] + -0x16 + (longlong)(int)plVar2[0x13] * 0x18) = uVar9;
              }
            }
          }
          else if (param_1[0x14] == 0) {
            FUN_1400b4960(param_1,(longlong)param_2,param_6,param_7);
          }
        }
        else if (0 < (longlong)*param_4) {
          lVar6 = 0;
          do {
            if (0 < (int)*(uint *)(plVar2 + 1)) {
              uVar7 = 0;
LAB_1400b2304:
              lVar8 = 0;
              do {
                bVar1 = *(byte *)(*(longlong *)(*plVar2 + uVar7 * 0x10) + lVar8);
                if (bVar1 == *(byte *)(*(longlong *)(param_4 + lVar6 * 8 + 4) + lVar8)) {
                  if ((ulonglong)bVar1 == 0) goto LAB_1400b2370;
                }
                else if ((&DAT_1400fd2b0)[bVar1] !=
                         (&DAT_1400fd2b0)[*(byte *)(*(longlong *)(param_4 + lVar6 * 8 + 4) + lVar8)]
                        ) goto LAB_1400b2350;
                lVar8 = lVar8 + 1;
              } while( true );
            }
LAB_1400b2360:
            lVar6 = lVar6 + 1;
          } while (lVar6 != *param_4);
        }
      }
      param_2 = (longlong *)param_2[8];
    } while (param_2 != (longlong *)0x0);
  }
  return;
LAB_1400b2350:
  uVar7 = uVar7 + 1;
  if (uVar7 == *(uint *)(plVar2 + 1)) goto LAB_1400b2360;
  goto LAB_1400b2304;
}

