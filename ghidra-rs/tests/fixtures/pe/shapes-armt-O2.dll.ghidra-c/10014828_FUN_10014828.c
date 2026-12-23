
void FUN_10014828(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 undefined4 param_6,uint param_7,uint param_8,uint param_9)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  bool bVar12;
  undefined1 auStack_b2 [22];
  uint local_9c;
  uint local_88 [13];
  uint local_54;
  uint local_50;
  undefined4 uStack_4c;
  uint local_48;
  undefined4 uStack_44;
  uint uStack_40;
  uint local_38;
  uint local_34;
  ushort local_30;
  
  uVar6 = param_9 & 0xffff;
  uVar11 = param_9 & 0x7fff;
  uVar8 = param_5 & 0xffff;
  if ((((uVar11 != 0x7fff) || (param_7 == 0 && (param_8 ^ 0x80000000) == 0)) &&
      ((uVar3 = 0, (uVar11 == 0 && param_7 == 0) && param_8 == 0 ||
       (uVar3 = param_7 | param_8, uVar3 == 0 && uVar6 == 0)))) ||
     ((uVar3 = 0x7fff, uVar11 == 0x7fff && (param_7 != 0 || (param_8 ^ 0x80000000) != 0) ||
      (uVar9 = param_5 & 0x7fff, uVar9 == 0x7fff)))) {
    FUN_1001f6aa(local_88 + 0xc,uVar3,param_3,param_4,uVar8,0,param_7,param_8,uVar6);
    FUN_1001f6aa(&local_48,auStack_b2 + -10,param_3,param_4,uVar8,0,param_7,param_8,uVar6);
    FUN_1001e12c(&local_38,uStack_44,local_88[0xc],local_54,local_50,uStack_4c,local_48,uStack_44,
                 uStack_40);
    local_9c = local_38;
    uVar8 = (uint)local_30;
    param_4 = local_34;
    goto LAB_1001495c;
  }
  uVar6 = param_5 & 0x7fff;
  local_9c = param_3;
  if (uVar6 < uVar11 ||
      uVar11 - uVar6 < (uint)(param_4 < param_8 || param_8 - param_4 < (uint)(param_3 <= param_7)))
  {
    if (param_4 != param_8 || (uVar11 != uVar6 || param_3 != param_7)) goto LAB_1001495c;
    if (0x7ffe < uVar9 &&
        (uint)(param_4 < 0x80000000 || 0x80000000 - param_4 < (uint)(param_3 == 0)) <=
        0x7fff - uVar9) {
      param_4 = param_4 | 0x40000000;
      uVar8 = param_5 & 0xffff;
      goto LAB_1001495c;
    }
    if ((uVar9 != 0x7fff || param_3 != 0) || param_4 != 0x80000000) {
LAB_10014c72:
      param_4 = 0;
      local_9c = 0;
      uVar8 = (uint)((ushort)param_5 & 0x8000);
      goto LAB_1001495c;
    }
LAB_10014c56:
    param_4 = 0xc0000000;
    local_9c = 0;
    uVar8 = 0x7fff;
  }
  else {
    if (uVar9 == 0) {
      local_88[8] = param_3;
      local_88[6] = 0;
      local_88[7] = 0;
      iVar5 = 0x40;
      local_88[4] = 0;
      local_88[5] = 0;
      local_88[9] = param_4;
      uVar8 = uVar6 << 0x10 | param_4 >> 0x10;
      iVar2 = LZCOUNT(param_3 >> 0x10 | param_4 << 0x10) + 0x20;
      if (uVar8 != 0) {
        iVar2 = LZCOUNT(uVar8);
      }
      if (param_3 << 0x10 != 0) {
        iVar5 = LZCOUNT(param_3 << 0x10);
      }
      if ((param_3 | param_4) >> 0x10 == 0 && (uVar6 == 0 && (param_4 & 0xffff) == 0)) {
        iVar2 = iVar5 + 0x40;
      }
      uVar6 = iVar2 + 0x70;
      iVar2 = -(uVar6 >> 3 & 0xc);
      uVar8 = uVar6 & 0x1f;
      local_9c = *(uint *)((int)local_88 + iVar2 + 0x20);
      uVar3 = *(int *)((int)local_88 + iVar2 + 0x24) << uVar8 | (local_9c >> 1) >> (uVar8 ^ 0x1f);
      local_9c = local_9c << uVar8;
      uVar6 = 1 - (uVar6 & 0x7f);
      if (uVar11 != 0) goto LAB_100148da;
LAB_10014a98:
      local_88[0] = param_7;
      iVar2 = LZCOUNT(param_7) + 0x20;
      local_88[1] = param_8;
      if (param_8 != 0) {
        iVar2 = LZCOUNT(param_8);
      }
      iVar2 = iVar2 + 0x40;
      if (uVar11 != 0) {
        iVar2 = LZCOUNT(uVar11) + 0x20;
      }
      uVar11 = iVar2 + 0x40;
      uVar8 = uVar11 & 0x1f;
      iVar2 = -(uVar11 >> 3 & 0xc);
      uVar10 = *(uint *)((int)local_88 + iVar2);
      param_7 = uVar10 << uVar8;
      param_8 = *(int *)((int)local_88 + iVar2 + 4) << uVar8 | (uVar10 >> 1) >> (uVar8 ^ 0x1f);
      uVar11 = 1 - (uVar11 & 0x7f);
      uVar8 = uVar6;
      if ((int)uVar11 < (int)uVar6) goto LAB_100148e4;
LAB_10014b04:
      uVar11 = 0;
      uVar10 = 0;
    }
    else {
      uVar6 = uVar9;
      uVar3 = param_4;
      if (uVar11 == 0) goto LAB_10014a98;
LAB_100148da:
      uVar8 = uVar6;
      if ((int)uVar6 <= (int)uVar11) goto LAB_10014b04;
LAB_100148e4:
      uVar6 = uVar11;
      uVar11 = 0;
      uVar10 = 0;
      do {
        uVar1 = (uVar3 - param_8) - (uint)(param_7 > local_9c);
        uVar4 = uVar11 - 1;
        uVar7 = uVar10 - (uVar11 == 0);
        if (param_8 < uVar3 || uVar3 - param_8 < (uint)(param_7 <= local_9c)) {
          uVar4 = uVar11;
          uVar7 = uVar10;
        }
        if ((int)uVar7 < 0) {
          uVar10 = uVar10 << 1 | uVar11 >> 0x1f;
          uVar11 = uVar11 << 1 | uVar3 >> 0x1f;
        }
        else {
          if ((uVar4 == 0 && local_9c - param_7 == 0) && (uVar7 == 0 && uVar1 == 0)) {
            if (!(uVar9 < 0x7fff ||
                 0x7fff - uVar9 <
                 (uint)(param_4 < 0x80000000 || 0x80000000 - param_4 < (uint)(param_3 == 0)))) {
              param_4 = param_4 | 0x40000000;
              uVar8 = param_5 & 0xffff;
              local_9c = param_3;
              goto LAB_1001495c;
            }
            if ((uVar9 != 0x7fff || param_3 != 0) || param_4 != 0x80000000) goto LAB_10014c72;
            local_9c = 0;
            param_4 = 0xc0000000;
            uVar8 = 0x7fff;
            goto LAB_1001495c;
          }
          uVar10 = uVar7 << 1 | uVar4 >> 0x1f;
          uVar11 = uVar4 << 1 | uVar1 >> 0x1f;
          uVar3 = uVar1;
          local_9c = local_9c - param_7;
        }
        uVar3 = uVar3 << 1 | local_9c >> 0x1f;
        uVar8 = uVar8 - 1;
        local_9c = local_9c << 1;
      } while ((int)uVar6 < (int)uVar8);
    }
    uVar7 = uVar11 - 1;
    uVar8 = uVar10 - (uVar11 == 0);
    if (param_8 < uVar3 || uVar3 - param_8 < (uint)(param_7 <= local_9c)) {
      uVar7 = uVar11;
      uVar8 = uVar10;
    }
    if (-1 < (int)uVar8) {
      bVar12 = local_9c < param_7;
      local_9c = local_9c - param_7;
      uVar3 = (uVar3 - param_8) - (uint)bVar12;
      if ((uVar8 == 0 && uVar3 == 0) && (uVar7 == 0 && local_9c == 0)) {
        if (0x7ffe < uVar9 &&
            (uint)(param_4 < 0x80000000 || 0x80000000 - param_4 < (uint)(param_3 == 0)) <=
            0x7fff - uVar9) {
          param_4 = param_4 | 0x40000000;
          uVar8 = param_5 & 0xffff;
          local_9c = param_3;
          goto LAB_1001495c;
        }
        if ((uVar9 != 0x7fff || param_3 != 0) || param_4 != 0x80000000) goto LAB_10014c72;
        goto LAB_10014c56;
      }
    }
    uVar8 = param_5 & 0x8000;
    if (-1 < (int)uVar3) {
      do {
        uVar3 = uVar3 << 1 | local_9c >> 0x1f;
        uVar6 = uVar6 - 1;
        local_9c = local_9c << 1;
      } while (uVar3 < 0x80000000);
    }
    if ((int)uVar6 < -0x3f) {
      local_9c = 0;
      param_4 = 0;
    }
    else if ((int)uVar6 < 1) {
      uVar11 = 1 - uVar6;
      param_4 = uVar3 >> (uVar11 & 0xff);
      local_9c = local_9c >> (uVar11 & 0xff) | uVar3 << (0x20 - uVar11 & 0xff);
      if (-1 < (int)(-uVar6 - 0x1f)) {
        local_9c = uVar3 >> (-uVar6 - 0x1f & 0xff);
        param_4 = 0;
      }
    }
    else {
      uVar8 = uVar8 | uVar6;
      param_4 = uVar3;
    }
  }
LAB_1001495c:
  *param_1 = local_9c;
  param_1[1] = param_4;
  *(short *)(param_1 + 2) = (short)uVar8;
  return;
}

