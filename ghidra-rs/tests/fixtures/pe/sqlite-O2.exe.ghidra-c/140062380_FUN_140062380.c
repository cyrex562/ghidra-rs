
void FUN_140062380(longlong *param_1,int *param_2,longlong param_3,int param_4)

{
  bool bVar1;
  longlong lVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  uint uVar6;
  uint uVar7;
  
  if ((param_2 != (int *)0x0) &&
     (lVar2 = (longlong)*param_2, *(longlong *)(param_2 + lVar2 * 8 + -4) == 0)) {
    uVar6 = (param_4 - (int)param_3) + 1;
    puVar3 = (undefined8 *)(param_3 + -1);
    do {
      puVar4 = puVar3;
      uVar6 = uVar6 - 1;
      puVar3 = (undefined8 *)((longlong)puVar4 + 1);
    } while (((&DAT_1400fd560)[*(byte *)((longlong)puVar4 + 1)] & 1) != 0);
    if (0 < (int)uVar6) {
      do {
        if (((&DAT_1400fd560)[*(byte *)((longlong)puVar4 + (ulonglong)uVar6)] & 1) == 0)
        goto LAB_140062410;
        uVar7 = uVar6 - 1;
        bVar1 = 0 < (int)uVar6;
        uVar6 = uVar7;
      } while (uVar7 != 0 && bVar1);
      uVar6 = 0;
    }
LAB_140062410:
    uVar5 = (ulonglong)(int)uVar6;
    puVar3 = FUN_14001cfd0(*param_1,uVar5 + 1);
    if (puVar3 != (undefined8 *)0x0) {
      FUN_1400d2d90(puVar3,(undefined8 *)((longlong)puVar4 + 1),uVar5);
      *(undefined1 *)((longlong)puVar3 + uVar5) = 0;
    }
    *(undefined8 **)(param_2 + lVar2 * 8 + -4) = puVar3;
    param_2[lVar2 * 8 + -1] = param_2[lVar2 * 8 + -1] & 0xfffffffcU | 1;
  }
  return;
}

