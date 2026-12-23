
undefined1 __cdecl __fixunsxfei(uchar *param_1,uint param_2,float10 param_3)

{
  uchar *puVar1;
  short sVar2;
  undefined8 uVar3;
  byte bVar4;
  byte bVar5;
  ushort uVar6;
  byte bVar7;
  byte bVar8;
  uint uVar9;
  uint uVar10;
  float10 fVar11;
  float10 fVar12;
  undefined6 uVar13;
  undefined2 in_stack_ffffff4e;
  undefined2 in_stack_ffffff50;
  undefined2 uVar14;
  ushort uStack_ae;
  byte local_a4;
  uint uStack_6c;
  ushort uStack_68;
  uint local_60;
  uint uStack_5c;
  undefined4 local_58;
  uint uStack_54;
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  uint local_44;
  undefined4 local_30;
  undefined4 local_2c;
  uint local_28;
  uint local_20;
  
  if (param_2 == 0) {
    uVar9 = 1;
  }
  else {
    uVar6 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar6 != 0) {
      for (; uVar6 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    bVar7 = 0x1f;
    if (uVar6 != 0) {
      bVar7 = (byte)sVar2;
    }
    uVar10 = 1 << (0x10 - (bVar7 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar9 = 8;
    if (uVar10 < 8) {
      uVar9 = uVar10;
    }
  }
  local_20 = -uVar9 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) -
                               (ushort)((param_2 & 7) == 0)) - 1) + uVar9 & 0xffff;
  uVar13 = (undefined6)((unkuint10)param_3 >> 0x20);
  switch(local_20 >> 2) {
  case 0:
    break;
  case 1:
    local_20 = (uint)(longlong)ROUND(param_3);
    *(uint *)param_1 = local_20;
    break;
  case 2:
    fVar11 = (float10)9.223372e+18;
    fVar12 = (float10)0;
    if (fVar11 <= param_3) {
      fVar12 = fVar11;
    }
    uStack_54 = (uint)((ulonglong)(longlong)ROUND(param_3 - fVar12) >> 0x20);
    local_20 = (uint)(fVar11 <= param_3) << 0x1f ^ uStack_54;
    local_58 = (undefined4)(longlong)ROUND(param_3 - fVar12);
    *(uint *)(param_1 + 4) = local_20;
    *(undefined4 *)param_1 = local_58;
    break;
  case 3:
    __fixunsxfti((ulong128 *)&local_30,
                 (float10)CONCAT28(in_stack_ffffff50,CONCAT26(in_stack_ffffff4e,uVar13)));
    *(undefined4 *)param_1 = local_30;
    *(undefined4 *)(param_1 + 4) = local_2c;
    *(uint *)(param_1 + 8) = local_28;
    local_20 = local_28;
    break;
  case 4:
    __fixunsxfti((ulong128 *)&local_50,
                 (float10)CONCAT28(in_stack_ffffff50,CONCAT26(in_stack_ffffff4e,uVar13)));
    *(undefined4 *)param_1 = local_50;
    *(undefined4 *)(param_1 + 4) = local_4c;
    *(undefined4 *)(param_1 + 8) = local_48;
    *(uint *)(param_1 + 0xc) = local_44;
    local_20 = local_44;
    break;
  default:
    uVar9 = 0;
    uStack_68 = (ushort)((unkuint10)param_3 >> 0x40);
    if ((uStack_68 - 1 & 0x7fff) < 0x7ffe) {
      uVar10 = uStack_68 & 0x7fff;
      uVar9 = 0x403e;
      if (0x403e < uVar10) {
        uVar9 = uVar10;
      }
      uVar9 = uVar9 + 0x7fffbfc2 & 0x7fffffff;
      if (0x403e < uVar10) {
        uStack_6c = (uint)((unkuint10)param_3 >> 0x20);
        uVar6 = uStack_68 & 0x8000 | 0x3ffe;
        uVar3 = SUB108(param_3,0);
        param_3 = (float10)CONCAT28(uVar6,uVar3);
        if ((!NAN(param_3)) &&
           (uVar10 = uVar6 & 0x7fff,
           uVar10 < 0x8000 && (uint)(0x7fffffff < uStack_6c) <= 0x7fff - uVar10)) {
          param_3 = (float10)CONCAT28(uStack_68 & 0x8000 | 0x403e,uVar3);
        }
      }
    }
    fVar11 = (float10)9.223372e+18;
    fVar12 = (float10)0;
    if (fVar11 <= param_3) {
      fVar12 = fVar11;
    }
    uStack_5c = (uint)((ulonglong)(longlong)ROUND(param_3 - fVar12) >> 0x20);
    uStack_5c = (uint)(fVar11 <= param_3) << 0x1f ^ uStack_5c;
    local_60 = (uint)(longlong)ROUND(param_3 - fVar12);
    if (local_20 == 0) {
      param_1 = (uchar *)0x1;
    }
    else {
      uVar10 = 0;
      do {
        puVar1 = param_1 + uVar10;
        puVar1[0] = '\0';
        puVar1[1] = '\0';
        puVar1[2] = '\0';
        puVar1[3] = '\0';
        uVar10 = uVar10 + 4;
      } while (local_20 != uVar10);
    }
    uVar14 = (undefined2)(uVar9 >> 3);
    uStack_ae = (ushort)(uVar9 >> 0x13);
    bVar7 = param_1[uVar9 >> 3];
    uVar10 = CONCAT31(0xff,(byte)uVar9) & 0xffffff07;
    bVar5 = (byte)uVar10;
    bVar4 = (char)(uVar10 >> 8) << bVar5;
    local_a4 = bVar5;
    if ((uVar9 & 7) != 0) {
      local_a4 = (byte)uVar9 & 7;
      bVar5 = -bVar5;
      bVar8 = (byte)(uStack_5c >> (bVar5 & 0x1f));
      if ((bVar5 & 0x20) == 0) {
        bVar8 = (byte)(local_60 >> (bVar5 & 0x1f)) | (byte)(uStack_5c << 0x20 - (bVar5 & 0x1f));
      }
      param_1[CONCAT22(uStack_ae,uVar14) + 8] =
           bVar8 | param_1[CONCAT22(uStack_ae,uVar14) + 8] & bVar4;
    }
    local_20 = (uint)(byte)((byte)(local_60 << local_a4) | bVar7 & ~bVar4) |
               local_60 << local_a4 & 0xffffff00;
    *(uint *)(param_1 + CONCAT22(uStack_ae,uVar14) + 4) =
         uStack_5c << local_a4 | local_60 >> 0x20 - local_a4;
    *(uint *)(param_1 + CONCAT22(uStack_ae,uVar14)) = local_20;
  }
  return (char)local_20;
}

