
ulonglong FUN_1400467c0(longlong *param_1,uint *param_2,int param_3,longlong *param_4)

{
  undefined8 *puVar1;
  longlong lVar2;
  longlong lVar3;
  ushort uVar4;
  uint uVar5;
  ulonglong uVar6;
  undefined1 **ppuVar7;
  longlong *plVar8;
  ulonglong uVar9;
  uint *puVar10;
  ulonglong in_stack_ffffffffffffff88;
  char *pcVar11;
  undefined1 *local_68 [2];
  uint local_58;
  ushort local_54;
  undefined1 *local_50;
  ulonglong local_48;
  
  if (*(uint *)(param_1 + 8) < (uint)param_2) {
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x1258b)
    ;
    return 0xb;
  }
  pcVar11 = (char *)(in_stack_ffffffffffffff88 & 0xffffffff00000000);
  ppuVar7 = &local_50;
  plVar8 = (longlong *)0x0;
  uVar6 = FUN_1400464f0(param_1,param_2,(longlong *)ppuVar7,0,0);
  if ((int)uVar6 != 0) {
    return uVar6;
  }
  if (((*(byte *)(param_1 + 4) & 4) == 0) &&
     (*(short *)(*(longlong *)(local_50 + 0x70) + 0x36) != 1)) {
    pcVar11 = "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a";
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x12592)
    ;
    uVar5 = 0xb;
    goto LAB_1400469c0;
  }
  uVar6 = (ulonglong)(byte)local_50[9];
  if (*(short *)(local_50 + 0x18) == 0) {
    uVar4 = 0;
    if (local_50[8] != '\0') goto LAB_1400468fc;
LAB_140046962:
    uVar5 = *(uint *)(*(longlong *)(local_50 + 0x50) + 8 + uVar6);
    param_2 = (uint *)(ulonglong)
                      (uVar5 >> 0x18 | (uVar5 & 0xff0000) >> 8 | (uVar5 & 0xff00) << 8 |
                      uVar5 << 0x18);
    ppuVar7 = (undefined1 **)0x1;
    plVar8 = param_4;
    uVar9 = FUN_1400467c0(param_1,param_2,1,param_4);
    uVar5 = (uint)uVar9;
    if (uVar5 != 0) goto LAB_1400469c0;
    if ((param_4 != (longlong *)0x0) && (local_50[1] == '\0')) {
      uVar4 = *(ushort *)(local_50 + 0x18);
LAB_140046904:
      *param_4 = *param_4 + (ulonglong)uVar4;
    }
  }
  else {
    uVar9 = 0;
    local_48 = uVar6;
    do {
      puVar10 = (uint *)((ulonglong)
                         (CONCAT11(*(undefined1 *)(*(longlong *)(local_50 + 0x60) + uVar9 * 2),
                                   *(undefined1 *)(*(longlong *)(local_50 + 0x60) + 1 + uVar9 * 2))
                         & *(ushort *)(local_50 + 0x1a)) + *(longlong *)(local_50 + 0x50));
      if (local_50[8] == '\0') {
        uVar5 = *puVar10;
        plVar8 = param_4;
        uVar6 = FUN_1400467c0(param_1,(uint *)(ulonglong)
                                              (uVar5 >> 0x18 | (uVar5 & 0xff0000) >> 8 |
                                               (uVar5 & 0xff00) << 8 | uVar5 << 0x18),1,param_4);
        uVar5 = (uint)uVar6;
        if (uVar5 != 0) goto LAB_1400469c0;
      }
      param_2 = puVar10;
      ppuVar7 = local_68;
      (**(code **)(local_50 + 0x80))(local_50);
      if ((local_58 != local_54) &&
         (ppuVar7 = local_68,
         uVar5 = FUN_140046a30((longlong)local_50,(longlong)puVar10,(longlong)local_68),
         param_2 = puVar10, uVar5 != 0)) goto LAB_1400469c0;
      uVar9 = uVar9 + 1;
      uVar4 = *(ushort *)(local_50 + 0x18);
    } while (uVar9 < uVar4);
    uVar6 = local_48;
    if (local_50[8] == '\0') goto LAB_140046962;
LAB_1400468fc:
    if (param_4 != (longlong *)0x0) goto LAB_140046904;
  }
  if (param_3 == 0) {
    uVar5 = FUN_14000bb90(*(longlong *)(local_50 + 0x70),param_2,ppuVar7,plVar8);
    if (uVar5 == 0) {
      FUN_14002bce0(local_50,*(byte *)(*(longlong *)(local_50 + 0x50) + uVar6) | 8);
      uVar5 = 0;
    }
  }
  else {
    uVar5 = FUN_140046cc0(*(longlong **)(local_50 + 0x48),local_50,
                          (ulonglong)*(uint *)(local_50 + 4));
  }
LAB_1400469c0:
  puVar1 = *(undefined8 **)(local_50 + 0x70);
  if ((*(byte *)((longlong)puVar1 + 0x34) & 0x20) == 0) {
    FUN_1400208a0(puVar1);
  }
  else {
    lVar2 = puVar1[5];
    *(int *)(lVar2 + 0x98) = *(int *)(lVar2 + 0x98) + -1;
    puVar1[4] = *(undefined8 *)(lVar2 + 0xa8);
    *(undefined8 **)(lVar2 + 0xa8) = puVar1;
    lVar3 = **(longlong **)(lVar2 + 0x48);
    (**(code **)(lVar3 + 0x90))
              (*(longlong **)(lVar2 + 0x48),
               (ulonglong)(*(int *)(puVar1 + 6) - 1) * *(longlong *)(lVar2 + 0xc0),puVar1[1],lVar3,
               pcVar11);
  }
  return (ulonglong)uVar5;
}

