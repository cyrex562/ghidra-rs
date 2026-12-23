
undefined1 __cdecl __fixxfei(uchar *param_1,uint param_2,float10 param_3)

{
  short sVar1;
  uint uVar2;
  undefined6 uVar3;
  int iVar4;
  uint uVar5;
  byte bVar6;
  sbyte sVar7;
  ushort uVar8;
  uint *puVar9;
  byte bVar10;
  uchar *puVar11;
  uint uVar12;
  uint uVar13;
  float10 extraout_ST0;
  float10 *local_ac;
  undefined4 in_stack_ffffff5a;
  undefined4 in_stack_ffffff5e;
  int in_stack_ffffff68;
  float10 *local_94;
  uint uStack_6c;
  ushort uStack_68;
  uint local_58;
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  uint local_44;
  uint local_40;
  uint local_3c;
  uint local_38;
  undefined4 local_30;
  undefined4 local_2c;
  uint local_28;
  
  if (param_2 == 0) {
    uVar12 = 1;
  }
  else {
    uVar8 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar8 != 0) {
      for (; uVar8 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar6 = 0x1f;
    if (uVar8 != 0) {
      bVar6 = (byte)sVar1;
    }
    uVar13 = 1 << (0x10 - (bVar6 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar12 = 8;
    if (uVar13 < 8) {
      uVar12 = uVar13;
    }
  }
  local_94 = (float10 *)
             (((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0)) - 1)
             + uVar12);
  uVar12 = -uVar12 & (uint)local_94 & 0xffff;
  uVar13 = uVar12 >> 2;
  local_ac = SUB104(param_3,0);
  uVar3 = (undefined6)((unkuint10)param_3 >> 0x20);
  switch(uVar13) {
  case 0:
    break;
  case 1:
    local_94 = (float10 *)(int)ROUND(param_3);
    *(float10 **)param_1 = local_94;
    break;
  case 2:
    local_58 = (uint)(longlong)ROUND(param_3);
    *(longlong *)param_1 = (longlong)ROUND(param_3);
    local_94 = (float10 *)local_58;
    break;
  case 3:
    __fixxfti((ulong128 *)&local_30,(float10)CONCAT46(in_stack_ffffff5e,uVar3));
    *(undefined4 *)param_1 = local_30;
    *(undefined4 *)(param_1 + 4) = local_2c;
    *(uint *)(param_1 + 8) = local_28;
    local_94 = (float10 *)local_28;
    break;
  case 4:
    __fixxfti((ulong128 *)&local_50,(float10)CONCAT46(in_stack_ffffff5e,uVar3));
    *(undefined4 *)param_1 = local_50;
    *(undefined4 *)(param_1 + 4) = local_4c;
    *(undefined4 *)(param_1 + 8) = local_48;
    *(uint *)(param_1 + 0xc) = local_44;
    local_94 = (float10 *)local_44;
    break;
  default:
    uStack_68 = (ushort)((unkuint10)param_3 >> 0x40);
    local_94 = local_ac;
    uStack_6c = (uint)((unkuint10)param_3 >> 0x20);
    if ((~(uint)uStack_68 & 0x7fff) == 0) {
LAB_00430aad:
      iVar4 = 0;
    }
    else if ((uStack_68 & 0x7fff) == 0) {
      if (local_ac == (float10 *)0x0 && uStack_6c == 0) goto LAB_00430aad;
      uVar2 = 0x1f;
      if (uStack_6c != 0) {
        for (; uStack_6c >> uVar2 == 0; uVar2 = uVar2 - 1) {
        }
      }
      uVar5 = 0x1f;
      if (local_ac != (float10 *)0x0) {
        for (; (uint)local_ac >> uVar5 == 0; uVar5 = uVar5 - 1) {
        }
      }
      uVar5 = uVar5 ^ 0x1f | 0x20;
      if (uStack_6c != 0) {
        uVar5 = uVar2 ^ 0x1f;
      }
      local_94 = (float10 *)0x0;
      if ((uVar5 & 0x20) == 0) {
        local_94 = (float10 *)((int)local_ac << ((byte)uVar5 & 0x1f));
      }
      uStack_68 = uStack_68 & 0x8000 | 0x3ffe;
      iVar4 = -0x3ffd - uVar5;
    }
    else {
      iVar4 = (uStack_68 & 0x7fff) - 0x3ffe;
      uStack_68 = uStack_68 & 0x8000 | 0x3ffe;
    }
    uVar5 = iVar4 - (iVar4 == uVar12 * 8 | 0x40);
    uVar2 = 0;
    if (0 < (int)uVar5) {
      ldexp__func_37(local_94,(float10)CONCAT46(in_stack_ffffff5e,
                                                CONCAT42(in_stack_ffffff5a,uStack_68)),
                     in_stack_ffffff68);
      param_3 = extraout_ST0;
      uVar2 = uVar5;
    }
    __fixxfti((ulong128 *)&local_40,
              (float10)CONCAT46(in_stack_ffffff5e,(int6)((unkuint10)param_3 >> 0x20)));
    uVar5 = uVar2 >> 5;
    if (uVar5 != 0) {
      iVar4 = uVar5 * 4;
      puVar11 = param_1;
      do {
        puVar11[0] = '\0';
        puVar11[1] = '\0';
        puVar11[2] = '\0';
        puVar11[3] = '\0';
        puVar11 = puVar11 + 4;
        iVar4 = iVar4 + -4;
      } while (iVar4 != 0);
    }
    bVar6 = (byte)uVar2;
    *(uint *)(param_1 + uVar5 * 4) = local_38 << (bVar6 & 0x1f);
    if (uVar13 != uVar5 + 1) {
      puVar9 = (uint *)(param_1 + uVar5 * 4 + 4);
      iVar4 = uVar13 * 4 + uVar5 * -4 + -4;
      do {
        *puVar9 = local_38;
        puVar9 = puVar9 + 1;
        iVar4 = iVar4 + -4;
      } while (iVar4 != 0);
    }
    if (uVar12 == 0) {
      param_1 = (uchar *)0x1;
    }
    bVar10 = bVar6 & 7;
    uVar12 = local_3c << bVar10 | local_40 >> 0x20 - bVar10;
    local_40 = local_40 << bVar10;
    uVar13 = uVar2 >> 3;
    local_94 = (float10 *)((local_3c >> 1) >> (~bVar10 & 0x1f) | (local_38 & 1) << bVar10);
    uVar8 = CONCAT11(param_1[uVar13],bVar6) & 0xff07;
    sVar7 = (sbyte)uVar8;
    if ((~uVar2 & 7) != 0) {
      local_94 = (float10 *)(uint)(byte)(-2 << sVar7 & param_1[uVar13 + 8] | (byte)local_94);
    }
    param_1[uVar13] = (byte)local_40 | (byte)(uVar8 >> 8) & ~(-1 << sVar7);
    *(uint *)(param_1 + uVar13 + 1) =
         (uint)CONCAT11((char)uVar12,(char)(local_40 >> 0x18)) << 0x10 | local_40 >> 8 & 0xffff;
    param_1[uVar13 + 5] = (uchar)(uVar12 >> 8);
    param_1[uVar13 + 6] = (uchar)(uVar12 >> 0x10);
    param_1[uVar13 + 7] = (uchar)(uVar12 >> 0x18);
    param_1[uVar13 + 8] = (uchar)local_94;
  }
  return (char)local_94;
}

