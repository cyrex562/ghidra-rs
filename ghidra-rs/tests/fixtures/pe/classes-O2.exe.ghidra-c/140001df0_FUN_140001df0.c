
void FUN_140001df0(undefined8 *param_1,undefined8 param_2,ulonglong param_3,undefined8 param_4)

{
  longlong *plVar1;
  undefined4 *puVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  longlong lVar5;
  ulonglong uVar6;
  undefined8 *puVar7;
  longlong lVar8;
  ulonglong uVar9;
  longlong lVar10;
  
  plVar1 = (longlong *)param_1[2];
  lVar5 = *plVar1;
  lVar8 = plVar1[1] - lVar5;
  uVar4 = (lVar8 >> 2) + 1;
  uVar6 = uVar4 >> 0x3e;
  if (uVar6 == 0) {
    uVar6 = 0x3fffffffffffffff;
    param_3 = plVar1[2] - lVar5;
    uVar9 = (longlong)param_3 >> 1;
    if ((ulonglong)((longlong)param_3 >> 1) <= uVar4) {
      uVar9 = uVar4;
    }
    if (0x7ffffffffffffffb < param_3) {
      uVar9 = 0x3fffffffffffffff;
    }
    if (uVar9 < 0x4000000000000000) {
      puVar2 = (undefined4 *)param_1[1];
      lVar5 = FUN_140004c30(uVar9 * 4,0x3fffffffffffffff,param_3,param_4);
      *(undefined4 *)(lVar5 + lVar8) = *puVar2;
      lVar10 = lVar5 + lVar8 + 4;
      puVar3 = (undefined8 *)*plVar1;
      puVar7 = (undefined8 *)((lVar5 + lVar8) - (plVar1[1] - (longlong)puVar3));
      FUN_140010230(puVar7,puVar3,plVar1[1] - (longlong)puVar3);
      *plVar1 = (longlong)puVar7;
      plVar1[1] = lVar10;
      plVar1[2] = lVar5 + uVar9 * 4;
      if (puVar3 != (undefined8 *)0x0) {
        FUN_140004d10(puVar3);
      }
      *(longlong *)*param_1 = lVar10;
      return;
    }
  }
  else {
    FUN_140001ee0(lVar5,uVar6,param_3,param_4);
  }
                    /* WARNING: Subroutine does not return */
  FUN_140001c40(lVar5,uVar6,param_3,param_4);
}

