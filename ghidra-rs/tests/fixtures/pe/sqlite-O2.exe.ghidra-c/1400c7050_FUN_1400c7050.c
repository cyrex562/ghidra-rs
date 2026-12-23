
void FUN_1400c7050(longlong *param_1,undefined8 param_2,longlong *param_3)

{
  char cVar1;
  ushort uVar2;
  ulonglong *puVar3;
  longlong lVar4;
  longlong *plVar5;
  longlong *plVar6;
  bool bVar7;
  uint uVar8;
  ulonglong uVar9;
  ushort uVar10;
  uint uVar11;
  int iVar12;
  int iVar13;
  ulonglong uVar14;
  char *pcVar15;
  undefined8 *puVar16;
  undefined8 *puVar17;
  longlong lVar18;
  undefined8 *puVar19;
  int iVar20;
  uint uVar21;
  uint uVar22;
  int iVar23;
  longlong local_60;
  int local_44;
  
  puVar3 = (ulonglong *)*param_3;
  if (puVar3 == (ulonglong *)0x0) {
    return;
  }
  lVar4 = *(longlong *)(*param_1 + 0x28);
  if (((~(uint)puVar3[1] & 0x202) == 0) && (*(char *)((longlong)puVar3 + 10) == '\x01')) {
    uVar14 = puVar3[2];
  }
  else {
    if (((uint)puVar3[1] & 1) != 0) {
      return;
    }
    uVar14 = FUN_140033110(puVar3,1);
  }
  if (uVar14 == 0) {
    return;
  }
  puVar3 = (ulonglong *)*param_3;
  uVar9 = puVar3[1];
  if (((uVar9 & 2) == 0) || (*(char *)((longlong)puVar3 + 10) != '\x01')) {
    if ((uVar9 & 0x10) == 0) {
      uVar11 = 0;
      if ((uVar9 & 1) == 0) {
        uVar11 = FUN_1400330e0(puVar3,1);
      }
    }
    else {
      uVar11 = *(uint *)((longlong)puVar3 + 0xc);
      if ((uVar9 & 0x4000) != 0) {
        uVar11 = uVar11 + (int)*puVar3;
      }
    }
  }
  else {
    uVar11 = *(uint *)((longlong)puVar3 + 0xc);
  }
  puVar3 = (ulonglong *)param_3[1];
  if (puVar3 == (ulonglong *)0x0) {
    return;
  }
  if (((~(uint)puVar3[1] & 0x202) == 0) && (*(char *)((longlong)puVar3 + 10) == '\x01')) {
    pcVar15 = (char *)puVar3[2];
  }
  else {
    if (((uint)puVar3[1] & 1) != 0) {
      return;
    }
    pcVar15 = (char *)FUN_140033110(puVar3,1);
  }
  if (pcVar15 == (char *)0x0) {
    return;
  }
  if (*pcVar15 == '\0') {
    plVar5 = (longlong *)*param_3;
    plVar6 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar6 + 9) & 0x24) != 0) {
      FUN_140032c20(plVar6);
    }
    lVar4 = plVar5[1];
    *plVar6 = *plVar5;
    plVar6[1] = lVar4;
    plVar6[2] = plVar5[2];
    uVar2 = *(ushort *)(plVar6 + 1);
    uVar10 = uVar2 & 0xfbff;
    *(ushort *)(plVar6 + 1) = uVar10;
    if ((uVar2 & 0x12) == 0) {
      return;
    }
    if ((*(byte *)((longlong)plVar5 + 9) & 8) == 0) {
      *(ushort *)(plVar6 + 1) = uVar10 | 0x1000;
      FUN_14000d550(plVar6);
      return;
    }
    return;
  }
  puVar3 = (ulonglong *)param_3[1];
  uVar9 = puVar3[1];
  if (((uVar9 & 2) == 0) || (*(char *)((longlong)puVar3 + 10) != '\x01')) {
    if ((uVar9 & 0x10) == 0) {
      iVar12 = 0;
      if ((uVar9 & 1) == 0) {
        iVar12 = FUN_1400330e0(puVar3,1);
      }
    }
    else {
      iVar12 = *(int *)((longlong)puVar3 + 0xc);
      if ((uVar9 & 0x4000) != 0) {
        iVar12 = iVar12 + (int)*puVar3;
      }
    }
  }
  else {
    iVar12 = *(int *)((longlong)puVar3 + 0xc);
  }
  puVar3 = (ulonglong *)param_3[2];
  if (puVar3 == (ulonglong *)0x0) {
    return;
  }
  if (((~(uint)puVar3[1] & 0x202) == 0) && (*(char *)((longlong)puVar3 + 10) == '\x01')) {
    puVar16 = (undefined8 *)puVar3[2];
  }
  else {
    if (((uint)puVar3[1] & 1) != 0) {
      return;
    }
    puVar16 = (undefined8 *)FUN_140033110(puVar3,1);
  }
  if (puVar16 == (undefined8 *)0x0) {
    return;
  }
  puVar3 = (ulonglong *)param_3[2];
  uVar9 = puVar3[1];
  if (((uVar9 & 2) == 0) || (*(char *)((longlong)puVar3 + 10) != '\x01')) {
    if ((uVar9 & 0x10) == 0) {
      local_44 = 0;
      if ((uVar9 & 1) == 0) {
        local_44 = FUN_1400330e0(puVar3,1);
      }
    }
    else {
      local_44 = *(int *)((longlong)puVar3 + 0xc);
      if ((uVar9 & 0x4000) != 0) {
        local_44 = local_44 + (int)*puVar3;
      }
    }
  }
  else {
    local_44 = *(int *)((longlong)puVar3 + 0xc);
  }
  local_60 = (longlong)(int)(uVar11 + 1);
  puVar17 = (undefined8 *)FUN_1400c8710(param_1,local_60);
  if (puVar17 != (undefined8 *)0x0) {
    if ((int)(uVar11 - iVar12) < 0) {
      iVar13 = 0;
      iVar23 = 0;
    }
    else {
      uVar22 = 0;
      iVar23 = 0;
      iVar20 = 0;
      do {
        cVar1 = *(char *)(uVar14 + (longlong)iVar20);
        if ((cVar1 == *pcVar15) &&
           (iVar13 = FUN_1400d1db0((longlong)iVar20 + uVar14,(longlong)pcVar15,(longlong)iVar12),
           iVar13 == 0)) {
          if (iVar12 < local_44) {
            if ((longlong)*(int *)(lVar4 + 0x88) <
                (longlong)(local_60 + (ulonglong)(uint)(local_44 - iVar12) + -1)) {
              FUN_14000e0f0(param_1);
LAB_1400c7474:
              FUN_140002d50((longlong)puVar17);
              return;
            }
            local_60 = local_60 + (ulonglong)(uint)(local_44 - iVar12);
            uVar21 = uVar22 + 1;
            uVar8 = uVar21 & uVar22;
            uVar22 = uVar21;
            if (uVar8 != 0) goto LAB_1400c73ca;
            puVar19 = (undefined8 *)
                      FUN_140002de0((longlong)puVar17,
                                    (longlong)(int)local_60 + (int)~uVar11 + local_60);
            if (puVar19 == (undefined8 *)0x0) {
              FUN_14000e190(param_1);
              goto LAB_1400c7474;
            }
          }
          else {
LAB_1400c73ca:
            puVar19 = puVar17;
          }
          puVar17 = puVar19;
          FUN_1400d2d90((undefined8 *)((longlong)iVar23 + (longlong)puVar17),puVar16,
                        (longlong)local_44);
          iVar23 = iVar23 + local_44;
          iVar20 = iVar20 + iVar12 + -1;
        }
        else {
          lVar18 = (longlong)iVar23;
          iVar23 = iVar23 + 1;
          *(char *)((longlong)puVar17 + lVar18) = cVar1;
        }
        iVar13 = iVar20 + 1;
        bVar7 = iVar20 < (int)(uVar11 - iVar12);
        iVar20 = iVar13;
      } while (bVar7);
    }
    FUN_1400d2d90((undefined8 *)((longlong)puVar17 + (longlong)iVar23),
                  (undefined8 *)(uVar14 + (longlong)iVar13),(longlong)(int)(uVar11 - iVar13));
    iVar23 = (uVar11 - iVar13) + iVar23;
    *(undefined1 *)((longlong)puVar17 + (longlong)iVar23) = 0;
    FUN_14000d700(param_1,puVar17,iVar23,'\x01',FUN_140002d50);
  }
  return;
}

