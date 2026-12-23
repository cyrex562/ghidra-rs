
ulonglong FUN_140040f20(byte *param_1,longlong param_2,uint param_3,undefined4 *param_4)

{
  char cVar1;
  byte bVar2;
  byte bVar3;
  ushort uVar4;
  longlong lVar5;
  longlong *plVar6;
  undefined4 uVar7;
  ulonglong uVar8;
  byte *pbVar9;
  longlong lVar10;
  byte *pbVar11;
  uint uVar12;
  int iVar13;
  int iVar14;
  undefined2 uVar15;
  int iVar16;
  ulonglong local_78;
  longlong local_70;
  ulonglong local_68;
  byte *local_60;
  undefined4 *local_58;
  uint local_4c;
  longlong local_48;
  
  if ((*param_1 == 0) && ((param_1[1] & 2) != 0)) {
    lVar5 = *(longlong *)(param_1 + 0x30);
    if (lVar5 == param_2) {
      *param_4 = 0;
      return 0;
    }
    if (lVar5 < param_2) {
      if ((param_1[1] & 8) != 0) goto LAB_140041200;
      if (lVar5 + 1 == param_2) {
        *param_4 = 0;
        uVar8 = FUN_140041720(param_1);
        if ((int)uVar8 != 0x65) {
          if ((int)uVar8 != 0) {
            return uVar8;
          }
          FUN_14002d200((longlong)param_1);
          if (*(longlong *)(param_1 + 0x30) == param_2) {
            return 0;
          }
        }
      }
    }
  }
  uVar8 = FUN_140046290(param_1);
  if ((int)uVar8 != 0x10) {
    if ((int)uVar8 != 0) {
      return uVar8;
    }
    local_4c = param_3 ^ 1;
    local_70 = param_2;
    local_60 = param_1;
    local_58 = param_4;
LAB_140040f7d:
    lVar5 = *(longlong *)(param_1 + 0x88);
    local_68 = (ulonglong)*(ushort *)(lVar5 + 0x18);
    iVar14 = *(ushort *)(lVar5 + 0x18) - 1;
    iVar16 = iVar14 >> ((byte)local_4c & 0x1f);
    *(short *)(param_1 + 0x56) = (short)iVar16;
    lVar10 = *(longlong *)(lVar5 + 0x68);
    uVar4 = *(ushort *)(lVar5 + 0x1a);
    local_48 = *(longlong *)(lVar5 + 0x60);
    cVar1 = *(char *)(lVar5 + 2);
    iVar13 = 0;
    do {
      pbVar11 = (byte *)((ulonglong)
                         (CONCAT11(*(undefined1 *)(local_48 + (longlong)iVar16 * 2),
                                   *(undefined1 *)(local_48 + 1 + (longlong)iVar16 * 2)) & uVar4) +
                        lVar10);
      if (cVar1 != '\0') {
        while ((char)*pbVar11 < '\0') {
          pbVar11 = pbVar11 + 1;
          if (*(byte **)(lVar5 + 0x58) <= pbVar11) {
            FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                          0x115de);
            return 0xb;
          }
        }
        pbVar11 = pbVar11 + 1;
      }
      FUN_140029720(pbVar11,&local_78);
      param_1 = local_60;
      uVar15 = (undefined2)iVar16;
      pbVar11 = local_60;
      if ((longlong)local_78 < local_70) {
        iVar13 = iVar16 + 1;
        if (iVar14 <= iVar16) goto LAB_140041061;
      }
      else {
        if ((longlong)local_78 <= local_70) {
          *(undefined2 *)(local_60 + 0x56) = uVar15;
          if (*(char *)(lVar5 + 8) != '\0') {
            local_60[1] = local_60[1] | 2;
            *(ulonglong *)(local_60 + 0x30) = local_78;
            pbVar11[0x46] = 0;
            pbVar11[0x47] = 0;
            *local_58 = 0;
            return 0;
          }
          goto LAB_140041095;
        }
        if (iVar16 <= iVar13) {
          uVar7 = 1;
          iVar16 = iVar13;
          goto LAB_140041086;
        }
        iVar14 = iVar16 + -1;
      }
      iVar16 = iVar14 + iVar13 >> 1;
    } while( true );
  }
LAB_140041200:
  *param_4 = 0xffffffff;
  return 0;
LAB_140041061:
  uVar7 = 0xffffffff;
  iVar16 = iVar13;
LAB_140041086:
  if (*(char *)(lVar5 + 8) != '\0') {
    *(undefined2 *)(local_60 + 0x56) = uVar15;
    *local_58 = uVar7;
    uVar8 = 0;
    goto LAB_140041257;
  }
LAB_140041095:
  lVar10 = *(longlong *)(lVar5 + 0x50);
  if (iVar16 < (int)local_68) {
    uVar8 = (ulonglong)
            (uVar4 & CONCAT11(*(undefined1 *)(local_48 + (longlong)iVar16 * 2),
                              *(undefined1 *)(local_48 + 1 + (longlong)iVar16 * 2)));
    uVar12 = (uint)*(byte *)(lVar10 + 2 + uVar8) << 8 |
             (uint)*(byte *)(lVar10 + 1 + uVar8) << 0x10 | (uint)*(byte *)(lVar10 + uVar8) << 0x18;
    pbVar9 = (byte *)(lVar10 + uVar8 + 3);
  }
  else {
    uVar8 = (ulonglong)*(byte *)(lVar5 + 9);
    uVar12 = (uint)*(byte *)(lVar10 + 10 + uVar8) << 8 |
             (uint)*(byte *)(lVar10 + 9 + uVar8) << 0x10 |
             (uint)*(byte *)(lVar10 + 8 + uVar8) << 0x18;
    pbVar9 = (byte *)(lVar10 + uVar8 + 0xb);
  }
  bVar2 = *pbVar9;
  *(short *)(local_60 + 0x56) = (short)iVar16;
  bVar3 = local_60[0x54];
  lVar10 = (longlong)(char)bVar3;
  if (0x12 < lVar10) {
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x11454)
    ;
    uVar8 = 0xb;
    goto LAB_140041257;
  }
  plVar6 = *(longlong **)(local_60 + 0x20);
  pbVar11[0x46] = 0;
  pbVar11[0x47] = 0;
  local_60[1] = local_60[1] & 0xf9;
  *(short *)(local_60 + lVar10 * 2 + 0x58) = (short)iVar16;
  *(longlong *)(local_60 + lVar10 * 8 + 0x90) = lVar5;
  pbVar11[0x56] = 0;
  pbVar11[0x57] = 0;
  local_60[0x54] = bVar3 + 1;
  uVar8 = FUN_1400464f0(plVar6,(ulonglong)(uVar12 | bVar2),(longlong *)(local_60 + 0x88),
                        (longlong)local_60,(uint)local_60[2]);
  if ((int)uVar8 != 0) {
LAB_140041257:
    pbVar11[0x46] = 0;
    pbVar11[0x47] = 0;
    return uVar8;
  }
  goto LAB_140040f7d;
}

