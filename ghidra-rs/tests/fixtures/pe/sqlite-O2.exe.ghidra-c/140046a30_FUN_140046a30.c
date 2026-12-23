
uint FUN_140046a30(longlong param_1,longlong param_2,longlong param_3)

{
  int *piVar1;
  longlong *plVar2;
  longlong lVar3;
  undefined8 *puVar4;
  undefined1 *puVar5;
  uint uVar6;
  uint uVar7;
  longlong *plVar8;
  longlong *plVar9;
  uint uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  undefined1 *local_50;
  uint local_44;
  
  uVar12 = (ulonglong)*(ushort *)(param_3 + 0x16) + param_2;
  if (*(ulonglong *)(param_1 + 0x58) < uVar12) {
    uVar6 = 0xb;
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x119ad)
    ;
  }
  else {
    plVar2 = *(longlong **)(param_1 + 0x48);
    uVar10 = (int)plVar2[7] - 4;
    uVar6 = ~(uint)*(ushort *)(param_3 + 0x14) + *(int *)(param_3 + 0x10) + uVar10;
    if (uVar10 <= uVar6) {
      uVar11 = (ulonglong)uVar6 / (ulonglong)uVar10;
      uVar6 = *(uint *)(uVar12 - 4);
      uVar6 = uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18;
      do {
        local_44 = 0;
        local_50 = (undefined1 *)0x0;
        if ((uVar6 < 2) || (*(uint *)(plVar2 + 8) < uVar6)) {
          FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                        0x119be);
          return 0xb;
        }
        uVar10 = (int)uVar11 - 1;
        uVar11 = (ulonglong)uVar10;
        if (uVar10 == 0) {
LAB_140046b0a:
          lVar3 = *plVar2;
          plVar8 = (longlong *)
                   (*DAT_14011cb08)(*(undefined8 *)(*(longlong *)(lVar3 + 0x118) + 0x40),uVar6,0);
          if (plVar8 != (longlong *)0x0) {
            lVar3 = *(longlong *)(lVar3 + 0x118);
            plVar9 = (longlong *)plVar8[1];
            if (*plVar9 == 0) {
              plVar9 = (longlong *)FUN_140026530(lVar3,uVar6,plVar8);
              if (plVar9 == (longlong *)0x0) goto LAB_140046c00;
            }
            else {
              piVar1 = (int *)(lVar3 + 0x18);
              *piVar1 = *piVar1 + 1;
              *(short *)((longlong)plVar9 + 0x36) = *(short *)((longlong)plVar9 + 0x36) + 1;
            }
            local_50 = (undefined1 *)plVar9[2];
            if (uVar6 != *(uint *)(local_50 + 4)) {
              *(longlong *)(local_50 + 0x50) = plVar9[1];
              *(longlong **)(local_50 + 0x70) = plVar9;
              *(longlong **)(local_50 + 0x48) = plVar2;
              *(uint *)(local_50 + 4) = uVar6;
              local_50[9] = 0;
            }
            goto LAB_140046b84;
          }
LAB_140046c00:
          uVar7 = FUN_140046cc0(plVar2,(undefined1 *)0x0,(ulonglong)uVar6);
          uVar6 = local_44;
        }
        else {
          uVar7 = FUN_14002d6f0(plVar2,uVar6,(longlong *)&local_50,&local_44);
          if (uVar7 != 0) {
            return uVar7;
          }
          if (local_50 == (undefined1 *)0x0) goto LAB_140046b0a;
LAB_140046b84:
          puVar5 = local_50;
          if (*(short *)(*(longlong *)(local_50 + 0x70) + 0x36) == 1) {
            uVar7 = FUN_140046cc0(plVar2,local_50,(ulonglong)uVar6);
          }
          else {
            uVar7 = 0xb;
            FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                          0x119d2);
          }
          puVar4 = *(undefined8 **)(puVar5 + 0x70);
          uVar6 = local_44;
          if (puVar4 != (undefined8 *)0x0) {
            if ((*(byte *)((longlong)puVar4 + 0x34) & 0x20) == 0) {
              FUN_1400208a0(puVar4);
              uVar6 = local_44;
            }
            else {
              lVar3 = puVar4[5];
              *(int *)(lVar3 + 0x98) = *(int *)(lVar3 + 0x98) + -1;
              puVar4[4] = *(undefined8 *)(lVar3 + 0xa8);
              *(undefined8 **)(lVar3 + 0xa8) = puVar4;
              (**(code **)(**(longlong **)(lVar3 + 0x48) + 0x90))
                        (*(longlong **)(lVar3 + 0x48),
                         (ulonglong)(*(int *)(puVar4 + 6) - 1) * *(longlong *)(lVar3 + 0xc0));
              uVar6 = local_44;
            }
          }
        }
        if (uVar7 != 0) {
          return uVar7;
        }
      } while (uVar10 != 0);
    }
    uVar6 = 0;
  }
  return uVar6;
}

