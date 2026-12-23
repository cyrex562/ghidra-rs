
ulonglong FUN_140046290(byte *param_1)

{
  char cVar1;
  uint uVar2;
  undefined8 *puVar3;
  longlong lVar4;
  byte bVar5;
  int iVar6;
  char *pcVar7;
  ulonglong uVar8;
  undefined8 uVar9;
  
  if ((char)param_1[0x54] < '\0') {
    uVar8 = (ulonglong)*(uint *)(param_1 + 0x50);
    if (*(uint *)(param_1 + 0x50) != 0) {
      if (2 < *param_1) {
        if (*param_1 == 4) {
          return (ulonglong)*(uint *)(param_1 + 4);
        }
        lVar4 = *(longlong *)(param_1 + 0x18);
        if (lVar4 != 0) {
          if (DAT_14011ca28 != 0) {
            iVar6 = (*DAT_14011ca60)(lVar4);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(lVar4);
          uVar8 = (ulonglong)*(uint *)(param_1 + 0x50);
        }
        param_1[0x18] = 0;
        param_1[0x19] = 0;
        param_1[0x1a] = 0;
        param_1[0x1b] = 0;
        param_1[0x1c] = 0;
        param_1[0x1d] = 0;
        param_1[0x1e] = 0;
        param_1[0x1f] = 0;
        *param_1 = 1;
      }
      uVar8 = FUN_1400464f0(*(longlong **)(*(longlong *)(param_1 + 8) + 8),uVar8,
                            (longlong *)(param_1 + 0x88),0,(uint)param_1[2]);
      if ((int)uVar8 != 0) {
        *param_1 = 1;
        return uVar8;
      }
      param_1[0x54] = 0;
      pcVar7 = *(char **)(param_1 + 0x88);
      param_1[0x55] = pcVar7[1];
      cVar1 = *pcVar7;
      goto joined_r0x00014004648c;
    }
LAB_1400463a8:
    *param_1 = 1;
    uVar8 = 0x10;
  }
  else {
    pcVar7 = *(char **)(param_1 + 0x88);
    if (param_1[0x54] == 0) {
      cVar1 = *pcVar7;
joined_r0x00014004648c:
      if ((cVar1 != '\0') && ((bool)pcVar7[1] == (*(longlong *)(param_1 + 0x80) == 0)))
      goto LAB_14004635a;
      uVar9 = 0x114de;
    }
    else {
      while( true ) {
        puVar3 = *(undefined8 **)(pcVar7 + 0x70);
        if ((*(byte *)((longlong)puVar3 + 0x34) & 0x20) == 0) {
          FUN_1400208a0(puVar3);
        }
        else {
          lVar4 = puVar3[5];
          *(int *)(lVar4 + 0x98) = *(int *)(lVar4 + 0x98) + -1;
          puVar3[4] = *(undefined8 *)(lVar4 + 0xa8);
          *(undefined8 **)(lVar4 + 0xa8) = puVar3;
          (**(code **)(**(longlong **)(lVar4 + 0x48) + 0x90))
                    (*(longlong **)(lVar4 + 0x48),
                     (ulonglong)(*(int *)(puVar3 + 6) - 1) * *(longlong *)(lVar4 + 0xc0),puVar3[1]);
        }
        bVar5 = param_1[0x54] - 1;
        param_1[0x54] = bVar5;
        if (bVar5 == 0) break;
        pcVar7 = *(char **)(param_1 + (longlong)(char)bVar5 * 8 + 0x90);
      }
      pcVar7 = *(char **)(param_1 + 0x90);
      *(char **)(param_1 + 0x88) = pcVar7;
LAB_14004635a:
      param_1[0x56] = 0;
      param_1[0x57] = 0;
      param_1[0x46] = 0;
      param_1[0x47] = 0;
      bVar5 = param_1[1];
      param_1[1] = bVar5 & 0xf1;
      if (*(short *)(pcVar7 + 0x18) != 0) {
        *param_1 = 0;
        return 0;
      }
      if (pcVar7[8] != '\0') goto LAB_1400463a8;
      if (*(int *)(pcVar7 + 4) == 1) {
        uVar2 = *(uint *)(*(longlong *)(pcVar7 + 0x50) + 8 + (ulonglong)(byte)pcVar7[9]);
        *param_1 = 0;
        param_1[0x46] = 0;
        param_1[0x47] = 0;
        param_1[1] = bVar5 & 0xf1;
        *(char **)(param_1 + 0x90) = pcVar7;
        param_1[0x56] = 0;
        param_1[0x57] = 0;
        param_1[0x58] = 0;
        param_1[0x59] = 0;
        param_1[0x54] = 1;
        uVar8 = FUN_1400464f0(*(longlong **)(param_1 + 0x20),
                              (ulonglong)
                              (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 |
                              uVar2 << 0x18),(longlong *)(param_1 + 0x88),(longlong)param_1,
                              (uint)param_1[2]);
        return uVar8;
      }
      uVar9 = 0x114eb;
    }
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar9);
    uVar8 = 0xb;
  }
  return uVar8;
}

