
void FUN_1400cd5d0(longlong *param_1,int param_2,undefined8 *param_3)

{
  ulonglong *puVar1;
  undefined1 auVar2 [16];
  longlong lVar3;
  short sVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  bool bVar7;
  int iVar8;
  uint uVar9;
  ulonglong uVar10;
  undefined7 extraout_var;
  int iVar11;
  ulonglong uVar12;
  int iVar13;
  ulonglong uVar14;
  int iVar15;
  ulonglong uVar16;
  longlong local_d8;
  longlong lStack_d0;
  uint local_c8;
  undefined4 local_c4;
  uint local_c0;
  undefined2 local_bc;
  ulonglong local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  double local_98;
  undefined1 auStack_90 [2];
  char cStack_8e;
  char cStack_8d;
  char cStack_8c;
  undefined3 uStack_8b;
  
  if (param_2 == 0) {
    return;
  }
  puVar1 = (ulonglong *)*param_3;
  if (puVar1 == (ulonglong *)0x0) {
    return;
  }
  if (((~(uint)puVar1[1] & 0x202) == 0) && (*(char *)((longlong)puVar1 + 10) == '\x01')) {
    uVar10 = puVar1[2];
  }
  else {
    if (((uint)puVar1[1] & 1) != 0) {
      return;
    }
    uVar10 = FUN_140033110(puVar1,1);
  }
  if (uVar10 == 0) {
    return;
  }
  bVar7 = FUN_1400cdd60(param_1,param_2 - 1,param_3 + 1,&local_b8);
  uVar5 = _auStack_90;
  if ((int)CONCAT71(extraout_var,bVar7) != 0) {
    return;
  }
  local_c4 = *(undefined4 *)(*(longlong *)(*param_1 + 0x28) + 0x88);
  local_d8 = 0;
  lStack_d0 = 0;
  local_c8 = 0;
  local_c0 = 0;
  local_bc = 0;
  bVar7 = auStack_90[0] != '\0';
  if (bVar7) goto LAB_1400cd6fd;
  if (cStack_8e == '\0') {
    iVar15 = 1;
    iVar11 = 2000;
    iVar8 = 1;
LAB_1400cd6e0:
    if (auStack_90[1] == '\0') {
      iVar13 = iVar15 + 0xc;
      if (2 < iVar15) {
        iVar13 = iVar15;
      }
      iVar11 = iVar11 - (uint)(iVar15 < 3);
      sVar4 = (short)((uint)(iVar11 * -0x147b) >> 0x10);
      local_b8 = (ulonglong)
                 (((double)(int)(iVar8 + (iVar11 * 0x8ead + 0xa445afcU) / 100 +
                                 (iVar13 * 0x4ab51 + 0x4ab51) / 10000 +
                                ((iVar11 * 0x147b >> 0x15) - (iVar11 * 0x147b >> 0x1f)) +
                                (int)(short)(((sVar4 >> 3) - (sVar4 >> 0xf)) + 2)) + -1524.5) *
                 86400000.0);
      _auStack_90 = CONCAT71(stack0xffffffffffffff71,1);
      uVar6 = _auStack_90;
      cStack_8d = SUB81(uVar5,3);
      bVar7 = cStack_8d != '\0';
      _auStack_90 = uVar6;
      if (bVar7) {
        local_b8 = (longlong)(local_98 * 1000.0) +
                   (longlong)(int)uStack_a0 * 60000 + (longlong)local_a8._4_4_ * 3600000 + local_b8;
        cStack_8c = SUB81(uVar5,4);
        bVar7 = cStack_8c != '\0';
        if (bVar7) {
          local_b8 = local_b8 + (longlong)uStack_a0._4_4_ * -60000;
          uStack_8b = SUB83(uVar5,5);
          _auStack_90 = (uint5)(ushort)SUB82(uVar6,0);
        }
      }
      goto LAB_1400cd6fd;
    }
  }
  else if (0xffffc686 < (int)uStack_b0 - 10000U) {
    iVar11 = (int)uStack_b0;
    iVar15 = uStack_b0._4_4_;
    iVar8 = (int)local_a8;
    goto LAB_1400cd6e0;
  }
  local_98 = 0.0;
  local_a8 = 0;
  uStack_a0 = 0;
  local_b8 = 0;
  uStack_b0 = 0;
  _auStack_90 = 0x1000000000000;
LAB_1400cd6fd:
  FUN_1400cf880(&local_b8);
  uVar16 = 0;
  uVar14 = 0;
  do {
    if (*(char *)(uVar10 + uVar14) != '%') {
      if (*(char *)(uVar10 + uVar14) == '\0') {
        if (uVar16 <= uVar14 && uVar14 - uVar16 != 0) {
          uVar12 = (ulonglong)local_c0;
          iVar11 = (int)(uVar14 - uVar16);
          if (local_c0 + iVar11 < local_c8) {
            if (iVar11 != 0) {
              local_c0 = local_c0 + iVar11;
              FUN_1400d2d90((undefined8 *)(uVar12 + lStack_d0),(undefined8 *)(uVar10 + uVar16),
                            (longlong)iVar11);
            }
          }
          else {
            FUN_140005af0(&local_d8,(undefined8 *)(uVar10 + uVar16),iVar11);
          }
        }
        FUN_1400c4630(param_1,&local_d8);
        return;
      }
      uVar12 = uVar14;
      goto LAB_1400cd76e;
    }
    if (uVar16 <= uVar14 && uVar14 - uVar16 != 0) {
      uVar12 = (ulonglong)local_c0;
      iVar11 = (int)(uVar14 - uVar16);
      if (local_c0 + iVar11 < local_c8) {
        if (iVar11 != 0) {
          local_c0 = local_c0 + iVar11;
          FUN_1400d2d90((undefined8 *)(uVar12 + lStack_d0),(undefined8 *)(uVar16 + uVar10),
                        (longlong)iVar11);
        }
      }
      else {
        FUN_140005af0(&local_d8,(undefined8 *)(uVar16 + uVar10),iVar11);
      }
    }
    uVar9 = (uint)*(byte *)(uVar10 + 1 + uVar14);
    if (0x52 < uVar9 - 0x25) {
switchD_1400cd7e7_caseD_26:
      FUN_140005c40(&local_d8);
      return;
    }
    uVar12 = uVar14 + 1;
    uVar16 = uVar14 + 2;
    switch(uVar9) {
    case 0x25:
      iVar11 = 1;
      if (((ulonglong)local_c0 + 1 < (ulonglong)local_c8) ||
         (iVar11 = FUN_140005910(&local_d8,1), 0 < iVar11)) {
        uVar9 = iVar11 + 1;
        do {
          uVar14 = (ulonglong)local_c0;
          local_c0 = local_c0 + 1;
          *(undefined1 *)(lStack_d0 + uVar14) = 0x25;
          uVar9 = uVar9 - 1;
        } while (1 < uVar9);
      }
      goto LAB_1400cd76e;
    default:
      goto switchD_1400cd7e7_caseD_26;
    case 0x48:
      break;
    case 0x4a:
      goto LAB_1400cd9ca;
    case 0x4d:
      break;
    case 0x53:
      break;
    case 0x57:
    case 0x6a:
      break;
    case 0x59:
      break;
    case 100:
      break;
    case 0x66:
LAB_1400cd9ca:
      FUN_1400058e0();
      goto LAB_1400cd76e;
    case 0x6d:
      break;
    case 0x73:
      FUN_1400058e0();
      goto LAB_1400cd76e;
    case 0x77:
      lVar3 = (longlong)(local_b8 + 0x7b98a00) / 86400000;
      auVar2 = SEXT816(lVar3) * SEXT816(0x4924924924924925);
      iVar11 = 1;
      if (((ulonglong)local_c0 + 1 < (ulonglong)local_c8) ||
         (iVar11 = FUN_140005910(&local_d8,1), 0 < iVar11)) {
        uVar9 = iVar11 + 1;
        do {
          uVar14 = (ulonglong)local_c0;
          local_c0 = local_c0 + 1;
          *(char *)(lStack_d0 + uVar14) =
               (char)lVar3 + ((char)(auVar2._8_4_ >> 1) - (auVar2[0xf] >> 7)) * -7 + '0';
          uVar9 = uVar9 - 1;
        } while (1 < uVar9);
      }
      goto LAB_1400cd76e;
    }
    FUN_1400058e0();
LAB_1400cd76e:
    uVar14 = uVar12 + 1;
  } while( true );
}

