
uint FUN_1400b1d50(longlong *param_1,longlong *param_2,int *param_3,ulonglong param_4,byte param_5,
                  undefined *param_6,uint param_7)

{
  byte bVar1;
  uint uVar2;
  undefined1 (*pauVar3) [16];
  longlong *plVar4;
  longlong lVar5;
  ulonglong uVar6;
  uint uVar7;
  longlong lVar8;
  
  if (param_2 == (longlong *)0x0) {
    uVar7 = 0;
  }
  else {
    uVar7 = 0;
    do {
      if ((0x80 - (param_3 == (int *)0x0) == (uint)*(byte *)(param_2 + 2)) &&
         ((param_5 & *(byte *)((longlong)param_2 + 0x11)) != 0)) {
        if ((param_3 == (int *)0x0) || (plVar4 = (longlong *)param_2[4], plVar4 == (longlong *)0x0))
        {
LAB_1400b1ec0:
          uVar2 = 0xffffffff;
          if (*(char *)((longlong)param_2 + 0x12) == '\0') {
            plVar4 = (longlong *)param_1[0x14];
            if ((longlong *)param_1[0x14] == (longlong *)0x0) {
              plVar4 = param_1;
            }
            for (pauVar3 = (undefined1 (*) [16])plVar4[0x2e]; pauVar3 != (undefined1 (*) [16])0x0;
                pauVar3 = *(undefined1 (**) [16])(*pauVar3 + 8)) {
              if ((*(longlong **)*pauVar3 == param_2) && (*(uint *)(pauVar3[1] + 8) == param_7))
              goto LAB_1400b1db8;
            }
            pauVar3 = FUN_1400b3730(param_1,param_2,param_6,(ulonglong *)(ulonglong)param_7);
            if (pauVar3 != (undefined1 (*) [16])0x0) {
LAB_1400b1db8:
              uVar7 = uVar7 | *(uint *)(pauVar3[1] + (param_4 & 0xffffffff) * 4 + 0xc);
            }
            goto LAB_1400b1dd0;
          }
        }
        else {
          if (0 < (longlong)*param_3) {
            lVar5 = 0;
            do {
              if (0 < (int)*(uint *)(plVar4 + 1)) {
                uVar6 = 0;
LAB_1400b1e48:
                lVar8 = 0;
                do {
                  bVar1 = *(byte *)(*(longlong *)(*plVar4 + uVar6 * 0x10) + lVar8);
                  if (bVar1 == *(byte *)(*(longlong *)(param_3 + lVar5 * 8 + 4) + lVar8)) {
                    if ((ulonglong)bVar1 == 0) goto LAB_1400b1ec0;
                  }
                  else if ((&DAT_1400fd2b0)[bVar1] !=
                           (&DAT_1400fd2b0)
                           [*(byte *)(*(longlong *)(param_3 + lVar5 * 8 + 4) + lVar8)])
                  goto LAB_1400b1e90;
                  lVar8 = lVar8 + 1;
                } while( true );
              }
LAB_1400b1ea0:
              lVar5 = lVar5 + 1;
            } while (lVar5 != *param_3);
          }
          uVar2 = uVar7;
        }
      }
      else {
LAB_1400b1dd0:
        uVar2 = uVar7;
      }
      uVar7 = uVar2;
      param_2 = (longlong *)param_2[8];
    } while (param_2 != (longlong *)0x0);
  }
  return uVar7;
LAB_1400b1e90:
  uVar6 = uVar6 + 1;
  if (uVar6 == *(uint *)(plVar4 + 1)) goto LAB_1400b1ea0;
  goto LAB_1400b1e48;
}

