
uint FUN_140012680(int *param_1,longlong *param_2,ulonglong param_3,uint param_4,undefined *param_5)

{
  longlong *plVar1;
  longlong *plVar2;
  longlong lVar3;
  undefined8 *puVar4;
  uint uVar5;
  uint uVar6;
  ulonglong uVar7;
  
  if (param_1 == (int *)0x0) {
    FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x17542
                 );
    return 0x15;
  }
  plVar1 = *(longlong **)(param_1 + 8);
  uVar6 = 1;
  if (((int)(param_4 | (uint)param_3) < 0) ||
     ((longlong)*param_1 < (longlong)((param_3 & 0xffffffff) + (ulonglong)param_4))) {
LAB_140012727:
    *(uint *)(plVar1 + 10) = uVar6;
    uVar5 = uVar6;
  }
  else {
    plVar2 = *(longlong **)(param_1 + 6);
    uVar6 = 4;
    if (plVar2 == (longlong *)0x0) goto LAB_140012727;
    lVar3 = *(longlong *)(param_1 + 4);
    puVar4 = *(undefined8 **)(lVar3 + 8);
    *(undefined8 *)(puVar4[1] + 8) = *puVar4;
    uVar7 = (ulonglong)(param_4 + param_1[1]);
    uVar5 = (*(code *)param_5)(lVar3);
    if (uVar5 == 4) {
      if ((*(int *)((longlong)plVar2 + 0x24) == 0x319c2973) ||
         (*(int *)((longlong)plVar2 + 0x24) == 0x2df20da3)) {
        FUN_14000ce70(plVar2,uVar7,param_3,param_2);
      }
      FUN_1400302c0(plVar2);
      param_1[6] = 0;
      param_1[7] = 0;
      goto LAB_140012727;
    }
    *(uint *)(plVar2 + 7) = uVar5;
    *(uint *)(plVar1 + 10) = uVar5;
    if ((uVar5 == 0) && (uVar5 = 0, plVar1[0x32] == 0)) goto LAB_140012734;
  }
  FUN_140020a40(plVar1,uVar5);
LAB_140012734:
  if ((uVar5 == 0) && (*(char *)((longlong)plVar1 + 99) == '\0')) {
    return 0;
  }
  uVar6 = FUN_1400303b0(plVar1,uVar5);
  return uVar6;
}

