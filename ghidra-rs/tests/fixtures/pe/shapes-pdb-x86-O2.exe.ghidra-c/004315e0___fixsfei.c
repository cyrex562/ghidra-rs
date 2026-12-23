
undefined1 __cdecl __fixsfei(uchar *param_1,uint param_2,float param_3)

{
  short sVar1;
  float fVar2;
  byte bVar3;
  sbyte sVar4;
  ushort uVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uchar *puVar11;
  float in_stack_ffffff90;
  int in_stack_ffffff94;
  uint local_50;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  uint local_34;
  undefined4 local_30;
  undefined4 local_2c;
  uint local_28;
  
  if (param_2 == 0) {
    uVar10 = 1;
  }
  else {
    uVar5 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar5 != 0) {
      for (; uVar5 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar3 = 0x1f;
    if (uVar5 != 0) {
      bVar3 = (byte)sVar1;
    }
    uVar9 = 1 << (0x10 - (bVar3 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar10 = 8;
    if (uVar9 < 8) {
      uVar10 = uVar9;
    }
  }
  local_50 = ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0)) - 1) +
             uVar10;
  uVar10 = -uVar10 & local_50 & 0xffff;
  switch(uVar10 >> 2) {
  case 0:
    break;
  case 1:
    local_50 = (uint)param_3;
    *(uint *)param_1 = local_50;
    break;
  case 2:
    local_50 = (uint)(longlong)ROUND(param_3);
    *(longlong *)param_1 = (longlong)ROUND(param_3);
    break;
  case 3:
    __fixsfti((ulong128 *)&local_30,param_3);
    *(undefined4 *)param_1 = local_30;
    *(undefined4 *)(param_1 + 4) = local_2c;
    *(uint *)(param_1 + 8) = local_28;
    local_50 = local_28;
    break;
  case 4:
    __fixsfti((ulong128 *)&local_40,param_3);
    *(undefined4 *)param_1 = local_40;
    *(undefined4 *)(param_1 + 4) = local_3c;
    *(undefined4 *)(param_1 + 8) = local_38;
    *(uint *)(param_1 + 0xc) = local_34;
    local_50 = local_34;
    break;
  default:
    uVar9 = (uint)param_3 >> 0x17;
    if ((char)uVar9 == -1) {
LAB_00431765:
      iVar7 = 0;
      fVar2 = param_3;
    }
    else if ((uVar9 & 0xff) == 0) {
      if (((uint)param_3 & 0x7fffff) == 0) goto LAB_00431765;
      uVar9 = 0x1f;
      if ((int)param_3 << 9 != 0) {
        for (; (uint)((int)param_3 << 9) >> uVar9 == 0; uVar9 = uVar9 - 1) {
        }
      }
      bVar3 = (byte)(uVar9 ^ 0x1f);
      uVar8 = 0;
      if (bVar3 < 0x16) {
        uVar8 = (int)param_3 << (bVar3 + 1 & 0x1f) & 0x7fffff;
      }
      iVar7 = -0x7e - (uVar9 ^ 0x1f);
      fVar2 = (float)(((uint)param_3 & 0x80000000) + 0x3f000000 + uVar8);
    }
    else {
      fVar2 = (float)((uint)param_3 & 0x807fffff | 0x3f000000);
      iVar7 = (uVar9 & 0xff) - 0x7e;
    }
    uVar8 = iVar7 - (iVar7 == uVar10 * 8 | 0x18);
    uVar9 = 0;
    if (0 < (int)uVar8) {
      param_3 = fVar2;
      ldexp__func_86(in_stack_ffffff90,in_stack_ffffff94);
      uVar9 = uVar8;
    }
    iVar7 = (int)param_3 >> 0x18;
    uVar8 = uVar9 >> 5;
    if (uVar8 != 0) {
      iVar6 = uVar8 * 4;
      puVar11 = param_1;
      do {
        puVar11[0] = '\0';
        puVar11[1] = '\0';
        puVar11[2] = '\0';
        puVar11[3] = '\0';
        puVar11 = puVar11 + 4;
        iVar6 = iVar6 + -4;
      } while (iVar6 != 0);
    }
    iVar6 = uVar8 * 4 + 4;
    *(int *)(param_1 + uVar8 * 4) = iVar7 << ((byte)uVar9 & 0x1f);
    do {
      *(int *)(param_1 + iVar6) = iVar7;
      iVar6 = iVar6 + 4;
    } while ((uVar10 >> 2) * 4 != iVar6);
    if (uVar10 == 0) {
      param_1 = (uchar *)0x1;
    }
    local_50 = uVar9 >> 3;
    uVar10 = CONCAT31(0xff,(byte)uVar9) & 0xffffff07;
    sVar4 = (sbyte)uVar10;
    uVar10 = ((int)param_3 & 0x1ffffffU) << (sbyte)(uVar9 & 7) |
             (uint)(~((char)(uVar10 >> 8) << sVar4) & param_1[local_50]);
    if ((uVar9 & 7) != 7) {
      uVar10 = uVar10 | (uint)(-2 << sVar4 & param_1[local_50 + 3]) << 0x18;
    }
    *(uint *)(param_1 + local_50) = uVar10;
  }
  return (char)local_50;
}

