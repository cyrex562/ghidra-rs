
/* WARNING: Removing unreachable block (ram,0x0042f3f2) */

undefined1 __cdecl __fixunsdfei(uchar *param_1,uint param_2,double param_3)

{
  uchar *puVar1;
  short sVar2;
  char cVar3;
  byte bVar4;
  sbyte sVar5;
  ushort uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  double dVar11;
  undefined4 in_stack_ffffff7c;
  uint local_6c;
  uint local_60;
  uint uStack_5c;
  undefined4 local_58;
  uint uStack_54;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  uint local_34;
  undefined4 local_30;
  undefined4 local_2c;
  uint local_28;
  
  if (param_2 == 0) {
    uVar7 = 1;
  }
  else {
    uVar6 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar6 != 0) {
      for (; uVar6 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    bVar4 = 0x1f;
    if (uVar6 != 0) {
      bVar4 = (byte)sVar2;
    }
    uVar8 = 1 << (0x10 - (bVar4 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar7 = 8;
    if (uVar8 < 8) {
      uVar7 = uVar8;
    }
  }
  local_6c = -uVar7 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) -
                               (ushort)((param_2 & 7) == 0)) - 1) + uVar7 & 0xffff;
  uVar7 = (uint)((ulonglong)param_3 >> 0x20);
  switch(local_6c >> 2) {
  case 0:
    break;
  case 1:
    local_6c = (uint)param_3;
    *(uint *)param_1 = (int)(param_3 - 2147483648.0) & (int)local_6c >> 0x1f | local_6c;
    break;
  case 2:
    dVar11 = 9.223372036854776e+18;
    if (9.223372036854776e+18 > param_3) {
      dVar11 = 0.0;
    }
    uStack_54 = (uint)((ulonglong)(longlong)ROUND(param_3 - dVar11) >> 0x20);
    local_6c = (uint)(9.223372036854776e+18 <= param_3) << 0x1f ^ uStack_54;
    local_58 = (undefined4)(longlong)ROUND(param_3 - dVar11);
    *(uint *)(param_1 + 4) = local_6c;
    *(undefined4 *)param_1 = local_58;
    break;
  case 3:
    __fixunsdfti((ulong128 *)&local_30,(double)CONCAT44(in_stack_ffffff7c,uVar7));
    *(undefined4 *)param_1 = local_30;
    *(undefined4 *)(param_1 + 4) = local_2c;
    *(uint *)(param_1 + 8) = local_28;
    local_6c = local_28;
    break;
  case 4:
    __fixunsdfti((ulong128 *)&local_40,(double)CONCAT44(in_stack_ffffff7c,uVar7));
    *(undefined4 *)param_1 = local_40;
    *(undefined4 *)(param_1 + 4) = local_3c;
    *(undefined4 *)(param_1 + 8) = local_38;
    *(uint *)(param_1 + 0xc) = local_34;
    local_6c = local_34;
    break;
  default:
    uVar8 = 0;
    if (((uVar7 >> 0x14) - 1 & 0x7ff) < 0x7fe) {
      uVar9 = uVar7 >> 0x14 & 0x7ff;
      uVar7 = 0x433;
      if (0x433 < uVar9) {
        uVar7 = uVar9;
      }
      uVar8 = uVar7 + 0x7ffffbcd & 0x7fffffff;
      if (0x433 < uVar9) {
        param_3 = (double)((ulonglong)param_3 & 0x800fffffffffffff | 0x4330000000000000);
      }
    }
    dVar11 = 9.223372036854776e+18;
    if (9.223372036854776e+18 > param_3) {
      dVar11 = 0.0;
    }
    uStack_5c = (uint)((ulonglong)(longlong)ROUND(param_3 - dVar11) >> 0x20);
    uStack_5c = (uint)(9.223372036854776e+18 <= param_3) << 0x1f ^ uStack_5c;
    local_60 = (uint)(longlong)ROUND(param_3 - dVar11);
    if (local_6c == 0) {
      param_1 = (uchar *)0x1;
    }
    else {
      uVar7 = 0;
      do {
        puVar1 = param_1 + uVar7;
        puVar1[0] = '\0';
        puVar1[1] = '\0';
        puVar1[2] = '\0';
        puVar1[3] = '\0';
        uVar7 = uVar7 + 4;
      } while (local_6c != uVar7);
    }
    uVar7 = uVar8 >> 3;
    bVar4 = (byte)uVar8 & 7;
    uVar9 = uStack_5c << bVar4 | local_60 >> 0x20 - bVar4;
    iVar10 = local_60 << bVar4;
    cVar3 = (char)((byte)uVar8 << 5) >> 5;
    if (cVar3 < '\0') {
      uVar8 = CONCAT11(param_1[uVar7 + 7],cVar3 + '\x05') & 0xffffff07;
      sVar5 = (sbyte)uVar8;
      param_1[uVar7 + 7] =
           (byte)(uStack_5c >> (0x35U - sVar5 & 0x1f)) | ((byte)(uVar8 >> 8) >> sVar5) << sVar5;
      local_6c = uVar9 >> 0x10;
    }
    else {
      local_6c = uVar9 >> 0x10;
      if (cVar3 != '\x03') {
        uVar8 = CONCAT31(0xfe,cVar3) & 0xffffff07;
        local_6c = (uint)(byte)((char)(uVar8 >> 8) << ((byte)uVar8 | 4) & param_1[uVar7 + 6] |
                               (byte)(uVar9 >> 0x10));
      }
    }
    param_1[uVar7] = ~(-1 << bVar4) & param_1[uVar7] | (byte)iVar10;
    param_1[uVar7 + 1] = (uchar)((uint)iVar10 >> 8);
    param_1[uVar7 + 2] = (uchar)((uint)iVar10 >> 0x10);
    param_1[uVar7 + 3] = (uchar)((uint)iVar10 >> 0x18);
    param_1[uVar7 + 4] = (uchar)uVar9;
    param_1[uVar7 + 5] = (uchar)(uVar9 >> 8);
    param_1[uVar7 + 6] = (uchar)local_6c;
  }
  return (char)local_6c;
}

