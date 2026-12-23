
undefined1 (*) [16] FUN_14007f610(longlong param_1,int *param_2)

{
  int iVar1;
  undefined1 (*pauVar2) [16];
  undefined8 uVar3;
  undefined8 *puVar4;
  longlong lVar5;
  undefined8 *puVar6;
  longlong lVar7;
  longlong lVar8;
  ulonglong uVar9;
  
  if (param_2 != (int *)0x0) {
    uVar9 = (longlong)*param_2 * 0x30 + 0x10;
    if (param_1 == 0) {
      pauVar2 = (undefined1 (*) [16])FUN_140002c10(uVar9);
    }
    else {
      pauVar2 = (undefined1 (*) [16])FUN_14001cfd0(param_1,uVar9);
    }
    if (pauVar2 != (undefined1 (*) [16])0x0) {
      FUN_1400d1de0(pauVar2,0,uVar9);
      iVar1 = *param_2;
      *(int *)*pauVar2 = iVar1;
      if (iVar1 < 1) {
        return pauVar2;
      }
      lVar8 = 0x20;
      lVar7 = 0;
      do {
        uVar3 = FUN_14007ee00(param_1,*(undefined1 **)((longlong)param_2 + lVar8),0);
        *(undefined8 *)(*pauVar2 + lVar8) = uVar3;
        puVar4 = FUN_14007f0d0(param_1,*(int **)((longlong)param_2 + lVar8 + -8),0);
        *(undefined8 **)(pauVar2[-1] + lVar8 + 8) = puVar4;
        puVar4 = *(undefined8 **)((longlong)param_2 + lVar8 + -0x10);
        if (puVar4 == (undefined8 *)0x0) {
LAB_14007f690:
          puVar6 = (undefined8 *)0x0;
        }
        else {
          lVar5 = FUN_1400d1d60((longlong)puVar4);
          uVar9 = lVar5 + 1;
          if (param_1 == 0) {
            puVar6 = (undefined8 *)FUN_140002c10(uVar9);
          }
          else {
            puVar6 = FUN_14001cfd0(param_1,uVar9);
          }
          if (puVar6 == (undefined8 *)0x0) goto LAB_14007f690;
          FUN_1400d2d90(puVar6,puVar4,uVar9);
        }
        *(undefined8 **)(pauVar2[-1] + lVar8) = puVar6;
        lVar7 = lVar7 + 1;
        lVar8 = lVar8 + 0x30;
        if (*param_2 <= lVar7) {
          return pauVar2;
        }
      } while( true );
    }
  }
  return (undefined1 (*) [16])0x0;
}

