
ulonglong FUN_140047680(byte *param_1)

{
  short sVar1;
  ushort uVar2;
  ushort uVar3;
  uint uVar4;
  char *pcVar5;
  undefined8 *puVar6;
  longlong *plVar7;
  int iVar8;
  longlong lVar9;
  ulonglong uVar10;
  byte bVar11;
  undefined8 uVar12;
  int local_34;
  
  bVar11 = *param_1;
  do {
    if (bVar11 != 0) {
      if (bVar11 < 3) {
LAB_140047770:
        if (bVar11 == 2) {
LAB_140047790:
          *param_1 = 0;
          if (0 < *(int *)(param_1 + 4)) {
            return 0;
          }
        }
        else if (bVar11 == 1) {
          return 0x65;
        }
      }
      else {
        local_34 = 0;
        if (bVar11 != 4) {
          *param_1 = 1;
          if ((DAT_14011cbb8 != (code *)0x0) && (iVar8 = (*DAT_14011cbb8)(0x19a), iVar8 != 0)) {
            return 10;
          }
          uVar10 = FUN_140045ed0(param_1,*(byte **)(param_1 + 0x18),*(longlong *)(param_1 + 0x48),0,
                                 &local_34);
          if ((int)uVar10 != 0) {
            return uVar10;
          }
          lVar9 = *(longlong *)(param_1 + 0x18);
          if (lVar9 != 0) {
            if (DAT_14011ca28 != 0) {
              iVar8 = (*DAT_14011ca60)(lVar9);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(lVar9);
          }
          param_1[0x18] = 0;
          param_1[0x19] = 0;
          param_1[0x1a] = 0;
          param_1[0x1b] = 0;
          param_1[0x1c] = 0;
          param_1[0x1d] = 0;
          param_1[0x1e] = 0;
          param_1[0x1f] = 0;
          if (local_34 == 0) {
            bVar11 = *param_1;
            if (*(int *)(param_1 + 4) == 0) goto LAB_140047770;
          }
          else {
            *(int *)(param_1 + 4) = local_34;
            bVar11 = *param_1;
          }
          if (bVar11 != 0) goto LAB_140047770;
          *param_1 = 2;
          goto LAB_140047790;
        }
        if (*(uint *)(param_1 + 4) != 0) {
          return (ulonglong)*(uint *)(param_1 + 4);
        }
      }
    }
    pcVar5 = *(char **)(param_1 + 0x88);
    sVar1 = *(short *)(param_1 + 0x56);
    *(ushort *)(param_1 + 0x56) = sVar1 + 1U;
    if ((*pcVar5 == '\0') ||
       ((DAT_14011cbb8 != (code *)0x0 && (iVar8 = (*DAT_14011cbb8)(0x19c), iVar8 != 0)))) {
      uVar12 = 0x1172f;
LAB_140047962:
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar12
                   );
      return 0xb;
    }
    if ((ushort)(sVar1 + 1U) < *(ushort *)(pcVar5 + 0x18)) {
      if (pcVar5[8] != '\0') {
        return 0;
      }
      goto LAB_1400479d7;
    }
    if (pcVar5[8] == '\0') {
      bVar11 = param_1[0x54];
      lVar9 = (longlong)(char)bVar11;
      if (0x12 < lVar9) {
        uVar12 = 0x11454;
        goto LAB_140047962;
      }
      uVar4 = *(uint *)(*(longlong *)(pcVar5 + 0x50) + 8 + (ulonglong)(byte)pcVar5[9]);
      plVar7 = *(longlong **)(param_1 + 0x20);
      param_1[0x46] = 0;
      param_1[0x47] = 0;
      param_1[1] = param_1[1] & 0xf9;
      *(undefined2 *)(param_1 + lVar9 * 2 + 0x58) = *(undefined2 *)(param_1 + 0x56);
      *(undefined8 *)(param_1 + lVar9 * 8 + 0x90) = *(undefined8 *)(param_1 + 0x88);
      param_1[0x56] = 0;
      param_1[0x57] = 0;
      param_1[0x54] = bVar11 + 1;
      uVar10 = FUN_1400464f0(plVar7,(ulonglong)
                                    (uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8
                                    | uVar4 << 0x18),(longlong *)(param_1 + 0x88),(longlong)param_1,
                             (uint)param_1[2]);
      if ((int)uVar10 != 0) {
        return uVar10;
      }
      goto LAB_1400479d7;
    }
    do {
      bVar11 = param_1[0x54];
      if ((longlong)(char)bVar11 == 0) {
        *param_1 = 1;
        return 0x65;
      }
      param_1[0x46] = 0;
      param_1[0x47] = 0;
      param_1[1] = param_1[1] & 0xf9;
      *(undefined2 *)(param_1 + 0x56) = *(undefined2 *)(param_1 + (longlong)(char)bVar11 * 2 + 0x56)
      ;
      lVar9 = *(longlong *)(param_1 + 0x88);
      param_1[0x54] = bVar11 - 1;
      *(undefined8 *)(param_1 + 0x88) =
           *(undefined8 *)(param_1 + (longlong)(char)(bVar11 - 1) * 8 + 0x90);
      puVar6 = *(undefined8 **)(lVar9 + 0x70);
      if ((*(byte *)((longlong)puVar6 + 0x34) & 0x20) == 0) {
        FUN_1400208a0(puVar6);
      }
      else {
        lVar9 = puVar6[5];
        *(int *)(lVar9 + 0x98) = *(int *)(lVar9 + 0x98) + -1;
        puVar6[4] = *(undefined8 *)(lVar9 + 0xa8);
        *(undefined8 **)(lVar9 + 0xa8) = puVar6;
        (**(code **)(**(longlong **)(lVar9 + 0x48) + 0x90))
                  (*(longlong **)(lVar9 + 0x48),
                   (ulonglong)(*(int *)(puVar6 + 6) - 1) * *(longlong *)(lVar9 + 0xc0),puVar6[1]);
      }
      lVar9 = *(longlong *)(param_1 + 0x88);
      uVar2 = *(ushort *)(param_1 + 0x56);
      uVar3 = *(ushort *)(lVar9 + 0x18);
    } while (uVar3 <= uVar2);
    if (*(char *)(lVar9 + 1) == '\0') {
      return 0;
    }
    param_1[0x46] = 0;
    param_1[0x47] = 0;
    param_1[1] = param_1[1] & 0xf9;
    bVar11 = *param_1;
    if (bVar11 == 0) {
      *(ushort *)(param_1 + 0x56) = uVar2 + 1;
      if ((ushort)(uVar2 + 1) < uVar3) {
        if (*(char *)(lVar9 + 8) != '\0') {
          return 0;
        }
LAB_1400479d7:
        uVar10 = FUN_140047a00((longlong)param_1);
        return uVar10;
      }
      *(ushort *)(param_1 + 0x56) = uVar2;
    }
  } while( true );
}

