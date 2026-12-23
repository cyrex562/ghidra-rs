
void FUN_140073770(longlong *param_1,longlong param_2,longlong *param_3)

{
  byte bVar1;
  byte bVar2;
  longlong lVar3;
  int iVar4;
  undefined8 *puVar5;
  longlong lVar6;
  
  if (*(longlong *)(param_2 + 8) != 0) {
    if (param_3 != (longlong *)0x0) {
      lVar3 = *param_1;
LAB_140073795:
      lVar6 = 0;
      do {
        bVar1 = *(byte *)(*param_3 + lVar6);
        bVar2 = *(byte *)(*(longlong *)(param_2 + 8) + lVar6);
        if (bVar1 == bVar2) {
          if ((ulonglong)bVar1 == 0) {
            if ((*(longlong *)(param_2 + 0x10) != 0) ||
               (((param_3[3] != 0 && (*(longlong *)(param_2 + 0x18) != 0)) ||
                (*(char *)((longlong)param_3 + 0x23) == '\0')))) {
              FUN_1400117e0(param_1);
              return;
            }
            puVar5 = FUN_14007f0d0(lVar3,(int *)param_3[2],0);
            *(undefined8 **)(param_2 + 0x10) = puVar5;
            if ((int *)param_3[3] != (int *)0x0) {
              puVar5 = FUN_14007f0d0(lVar3,(int *)param_3[3],0);
              *(undefined8 **)(param_2 + 0x18) = puVar5;
            }
            puVar5 = *(undefined8 **)(param_2 + 8);
            if (puVar5 == (undefined8 *)0x0) goto LAB_1400738e1;
            if (lVar3 != 0) {
              if (*(longlong *)(lVar3 + 0x300) != 0) {
                FUN_14001cf80(lVar3,(ulonglong)puVar5);
                goto LAB_1400738e1;
              }
              if (puVar5 < *(undefined8 **)(lVar3 + 0x1f0)) {
                if (*(undefined8 **)(lVar3 + 0x1e0) <= puVar5) {
                  *puVar5 = *(undefined8 *)(lVar3 + 0x1d8);
                  *(undefined8 **)(lVar3 + 0x1d8) = puVar5;
                  goto LAB_1400738e1;
                }
                if (*(undefined8 **)(lVar3 + 0x1e8) <= puVar5) {
                  *puVar5 = *(undefined8 *)(lVar3 + 0x1c8);
                  *(undefined8 **)(lVar3 + 0x1c8) = puVar5;
                  goto LAB_1400738e1;
                }
              }
            }
            if (DAT_14011ca28 != 0) {
              iVar4 = (*DAT_14011ca60)(puVar5);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(puVar5);
LAB_1400738e1:
            *(undefined8 *)(param_2 + 8) = 0;
            return;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) goto LAB_1400737d0;
        lVar6 = lVar6 + 1;
      } while( true );
    }
LAB_1400737d9:
    FUN_1400117e0(param_1);
  }
  return;
LAB_1400737d0:
  param_3 = (longlong *)param_3[8];
  if (param_3 == (longlong *)0x0) goto LAB_1400737d9;
  goto LAB_140073795;
}

