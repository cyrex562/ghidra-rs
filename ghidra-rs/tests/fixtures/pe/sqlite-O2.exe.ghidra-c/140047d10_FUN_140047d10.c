
uint FUN_140047d10(longlong param_1,longlong param_2)

{
  ushort uVar1;
  undefined8 *puVar2;
  longlong lVar3;
  longlong *plVar4;
  char *pcVar5;
  uint uVar6;
  char cVar7;
  uint *puVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  char *pcVar13;
  longlong local_50;
  longlong local_48;
  
  puVar2 = *(undefined8 **)(param_1 + 0x38);
  lVar3 = *(longlong *)(param_1 + 0x88);
  uVar1 = *(ushort *)(param_1 + 0x44);
  if ((*(ulonglong *)(lVar3 + 0x58) < (longlong)puVar2 + (ulonglong)uVar1) ||
     (puVar2 < (undefined8 *)((ulonglong)*(ushort *)(lVar3 + 0x12) + *(longlong *)(lVar3 + 0x50))))
  {
    uVar6 = 0xb;
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x12240)
    ;
  }
  else {
    uVar12 = *(int *)(param_2 + 0x28) + *(int *)(param_2 + 0x24);
    pcVar13 = (char *)(ulonglong)(uint)uVar1;
    local_48 = param_2;
    uVar6 = FUN_14004ab80(lVar3,puVar2,param_2,(longlong *)0x0,(uint)uVar1);
    if (uVar6 == 0) {
      uVar1 = *(ushort *)(param_1 + 0x44);
      uVar11 = (uint)uVar1;
      uVar6 = 0;
      if (uVar12 != uVar1) {
        uVar6 = *(uint *)(*(longlong *)(param_1 + 0x38) + (ulonglong)(uint)uVar1);
        uVar9 = uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18;
        plVar4 = *(longlong **)(lVar3 + 0x48);
        uVar10 = (int)plVar4[7] - 4;
        do {
          uVar6 = (**(code **)(*plVar4 + 0x108))(*plVar4,uVar9,&local_50,0,pcVar13);
          if (uVar6 != 0) {
            return uVar6;
          }
          pcVar5 = *(char **)(local_50 + 0x10);
          if (uVar9 == *(uint *)(pcVar5 + 4)) {
            if (*(short *)(*(longlong *)(pcVar5 + 0x70) + 0x36) != 1) goto LAB_140047e69;
LAB_140047e5f:
            if (*pcVar5 != '\0') goto LAB_140047e69;
            if (uVar10 + uVar11 < uVar12) {
              puVar8 = *(uint **)(pcVar5 + 0x50);
              uVar6 = *puVar8;
              uVar9 = uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 |
                      uVar6 << 0x18;
            }
            else {
              uVar10 = uVar12 - uVar11;
              puVar8 = *(uint **)(pcVar5 + 0x50);
            }
            pcVar13 = (char *)(ulonglong)uVar10;
            uVar6 = FUN_14004ab80((longlong)pcVar5,(undefined8 *)(puVar8 + 1),local_48,
                                  (longlong *)(ulonglong)uVar11,uVar10);
          }
          else {
            *(undefined8 *)(pcVar5 + 0x50) = *(undefined8 *)(local_50 + 8);
            *(longlong *)(pcVar5 + 0x70) = local_50;
            *(longlong **)(pcVar5 + 0x48) = plVar4;
            *(uint *)(pcVar5 + 4) = uVar9;
            cVar7 = '\0';
            if (uVar9 == 1) {
              cVar7 = 'd';
            }
            pcVar5[9] = cVar7;
            if (*(short *)(local_50 + 0x36) == 1) goto LAB_140047e5f;
LAB_140047e69:
            pcVar13 = "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a";
            uVar6 = 0xb;
            FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                          0x12253);
          }
          puVar2 = *(undefined8 **)(pcVar5 + 0x70);
          if (puVar2 != (undefined8 *)0x0) {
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
                         (ulonglong)(*(int *)(puVar2 + 6) - 1) * *(longlong *)(lVar3 + 0xc0),
                         puVar2[1]);
            }
          }
          if (uVar6 != 0) {
            return uVar6;
          }
          uVar11 = uVar11 + uVar10;
          uVar6 = 0;
        } while ((int)uVar11 < (int)uVar12);
      }
    }
  }
  return uVar6;
}

