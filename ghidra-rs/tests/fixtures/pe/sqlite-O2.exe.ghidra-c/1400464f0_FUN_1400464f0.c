
ulonglong FUN_1400464f0(longlong *param_1,undefined8 param_2,longlong *param_3,longlong param_4,
                       undefined4 param_5)

{
  char *pcVar1;
  undefined8 *puVar2;
  longlong lVar3;
  char cVar4;
  uint uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  longlong local_38;
  
  uVar7 = (uint)param_2;
  if (*(uint *)(param_1 + 8) < uVar7) {
    uVar8 = 0xb;
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x108c0)
    ;
    goto LAB_140046559;
  }
  uVar5 = (**(code **)(*param_1 + 0x108))(*param_1,param_2,&local_38,param_5);
  uVar8 = (ulonglong)uVar5;
  if (uVar5 != 0) goto LAB_140046559;
  pcVar1 = *(char **)(local_38 + 0x10);
  *param_3 = (longlong)pcVar1;
  if (*pcVar1 == '\0') {
    if (uVar7 != *(uint *)(pcVar1 + 4)) {
      *(undefined8 *)(pcVar1 + 0x50) = *(undefined8 *)(local_38 + 8);
      *(longlong *)(pcVar1 + 0x70) = local_38;
      *(longlong **)(pcVar1 + 0x48) = param_1;
      *(uint *)(pcVar1 + 4) = uVar7;
      cVar4 = 'd';
      if (uVar7 != 1) {
        cVar4 = '\0';
      }
      pcVar1[9] = cVar4;
    }
    uVar6 = FUN_140028e20(pcVar1);
    uVar8 = uVar6 & 0xffffffff;
    if ((int)uVar6 == 0) goto LAB_140046599;
  }
  else {
LAB_140046599:
    if (param_4 == 0) {
      return 0;
    }
    if ((*(short *)(*param_3 + 0x18) != 0) && (*(char *)(*param_3 + 1) == *(char *)(param_4 + 0x55))
       ) {
      return 0;
    }
    uVar8 = 0xb;
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x108d5)
    ;
  }
  if (*param_3 != 0) {
    puVar2 = *(undefined8 **)(*param_3 + 0x70);
    if ((*(byte *)((longlong)puVar2 + 0x34) & 0x20) == 0) {
      FUN_1400208a0(puVar2);
    }
    else {
      lVar3 = puVar2[5];
      *(int *)(lVar3 + 0x98) = *(int *)(lVar3 + 0x98) + -1;
      puVar2[4] = *(undefined8 *)(lVar3 + 0xa8);
      *(undefined8 **)(lVar3 + 0xa8) = puVar2;
      (**(code **)(**(longlong **)(lVar3 + 0x48) + 0x90))
                (*(longlong **)(lVar3 + 0x48),
                 (ulonglong)(*(int *)(puVar2 + 6) - 1) * *(longlong *)(lVar3 + 0xc0),puVar2[1]);
    }
  }
LAB_140046559:
  if (param_4 != 0) {
    cVar4 = *(char *)(param_4 + 0x54) + -1;
    *(char *)(param_4 + 0x54) = cVar4;
    *(undefined8 *)(param_4 + 0x88) = *(undefined8 *)(param_4 + 0x90 + (longlong)cVar4 * 8);
  }
  return uVar8;
}

