
undefined1 __cdecl __fixhfei(uchar *param_1,uint param_2,float2 param_3)

{
  short sVar1;
  float2 fVar2;
  byte bVar3;
  byte bVar4;
  ushort uVar5;
  ushort uVar6;
  int *piVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
  uint uVar11;
  float fVar12;
  int in_stack_ffffff94;
  uint local_58;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  uint local_34;
  undefined4 local_30;
  undefined4 local_2c;
  uint local_28;
  
  if (param_2 == 0) {
    uVar11 = 1;
  }
  else {
    uVar5 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar5 != 0) {
      for (; uVar5 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar4 = 0x1f;
    if (uVar5 != 0) {
      bVar4 = (byte)sVar1;
    }
    uVar10 = 1 << (0x10 - (bVar4 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar11 = 8;
    if (uVar10 < 8) {
      uVar11 = uVar10;
    }
  }
  uVar11 = -uVar11 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0)
                              ) - 1) + uVar11 & 0xffff;
  local_58 = uVar11 >> 2;
  switch(uVar11 >> 2) {
  case 0:
    break;
  case 1:
    fVar12 = __extendhfsf2(param_3);
    local_58 = (uint)fVar12;
    *(uint *)param_1 = local_58;
    break;
  case 2:
    fVar12 = __extendhfsf2(param_3);
    local_58 = (uint)(longlong)ROUND(fVar12);
    *(longlong *)param_1 = (longlong)ROUND(fVar12);
    break;
  case 3:
    __fixhfti((ulong128 *)&local_30,param_3);
    *(undefined4 *)param_1 = local_30;
    *(undefined4 *)(param_1 + 4) = local_2c;
    *(uint *)(param_1 + 8) = local_28;
    local_58 = local_28;
    break;
  case 4:
    __fixhfti((ulong128 *)&local_40,param_3);
    *(undefined4 *)param_1 = local_40;
    *(undefined4 *)(param_1 + 4) = local_3c;
    *(undefined4 *)(param_1 + 8) = local_38;
    *(uint *)(param_1 + 0xc) = local_34;
    local_58 = local_34;
    break;
  default:
    fVar2 = param_3;
    if ((~(byte)((ushort)param_3 >> 10) & 0x1f) == 0) {
      iVar8 = 0;
    }
    else if (((ushort)param_3 >> 10 & 0x1f) == 0) {
      iVar8 = 0;
      if (((ushort)param_3 & 0x3ff) != 0) {
        uVar5 = 0xf;
        if ((ushort)((short)param_3 << 6) != 0) {
          for (; (ushort)((short)param_3 << 6) >> uVar5 == 0; uVar5 = uVar5 - 1) {
          }
        }
        bVar4 = (byte)(uVar5 ^ 0xf);
        uVar6 = 0;
        if (bVar4 < 9) {
          uVar6 = (short)param_3 << (bVar4 + 1 & 0xf) & 0x3ff;
        }
        iVar8 = -0xe - (uVar5 ^ 0xf);
        fVar2 = (float2)(((ushort)param_3 & 0x8000) + 0x3800 + uVar6);
      }
    }
    else {
      iVar8 = ((ushort)param_3 >> 10 & 0x1f) - 0xe;
      fVar2 = (float2)((ushort)param_3 & 0x83ff | 0x3800);
    }
    uVar10 = iVar8 - ((iVar8 == uVar11 * 8) + 0xb);
    local_58 = 0;
    if (0 < (int)uVar10) {
      ldexp__func_90(fVar2,in_stack_ffffff94);
      local_58 = uVar10;
    }
    fVar12 = __extendhfsf2(param_3);
    iVar8 = (int)(short)(int)fVar12 >> 0xb;
    bVar4 = (byte)local_58;
    *(int *)param_1 = iVar8 << (bVar4 & 0x1f);
    if (uVar11 != 4) {
      iVar9 = uVar11 - 4;
      piVar7 = (int *)param_1;
      do {
        piVar7 = piVar7 + 1;
        *piVar7 = iVar8;
        iVar9 = iVar9 + -4;
      } while (iVar9 != 0);
    }
    if (uVar11 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar11 = (int)(short)(int)fVar12 & 0xfff;
    uVar5 = (ushort)(uVar11 << (bVar4 & 0x1f)) |
            (ushort)(byte)(~(-1 << (bVar4 & 0x1f)) & (byte)*(ushort *)param_1);
    bVar4 = (char)(bVar4 << 5) >> 5;
    if ((int)uVar10 < 5) {
      if (-1 < (char)bVar4) {
        local_58 = (uint)*(byte *)((int)param_1 + 1);
        uVar5 = uVar5 | (ushort)(-2 << (bVar4 + 3 & 7) & *(byte *)((int)param_1 + 1)) << 8;
      }
    }
    else {
      bVar4 = bVar4 & 3;
      bVar3 = ((byte)*(ushort *)((int)param_1 + 2) >> bVar4) << bVar4;
      local_58 = (uint)CONCAT11(bVar3,0xc - bVar4);
      *(byte *)((int)param_1 + 2) = (byte)(uVar11 >> (0xc - bVar4 & 0x1f)) | bVar3;
    }
    *(ushort *)param_1 = uVar5;
  }
  return (char)local_58;
}

