
float16 * __cdecl __extendhftf2(float16 *__return_storage_ptr__,float2 param_1)

{
  byte bVar1;
  ushort uVar2;
  uint uVar3;
  float2 fVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint local_30 [8];
  
  fVar4 = ABS(param_1);
  if ((ushort)((short)fVar4 - 0x400U) < 0x7800) {
    uVar5 = (uint)(ushort)fVar4 * 0x40 + 0x3ff00000;
  }
  else {
    local_30[0] = (uint)(ushort)fVar4;
    if (local_30[0] < 0x7c00) {
      if (ABS(param_1) == FLOAT_UNKNOWN) {
        iVar6 = 0;
        uVar7 = 0;
        uVar8 = 0;
        uVar5 = 0;
      }
      else {
        uVar2 = 0xf;
        if (ABS(param_1) != FLOAT_UNKNOWN) {
          for (; (ushort)fVar4 >> uVar2 == 0; uVar2 = uVar2 - 1) {
          }
        }
        uVar3 = (uVar2 ^ 0xf) + 0x1b & 0x1f;
        bVar1 = (char)uVar3 + 0x66;
        uVar2 = CONCAT11(bVar1 >> 3,bVar1) & 0xcff;
        bVar1 = (byte)uVar2;
        iVar6 = (int)(char)-(char)(uVar2 >> 8);
        local_30[3] = 0;
        local_30[2] = 0;
        local_30[1] = 0;
        uVar5 = *(uint *)((int)local_30 + iVar6 + 8);
        uVar7 = *(uint *)((int)local_30 + iVar6 + 4);
        uVar8 = uVar5 << (bVar1 & 0x1f) | uVar7 >> 0x20 - (bVar1 & 0x1f);
        uVar5 = (0x3ff1 - uVar3) * 0x10000 |
                (*(int *)((int)local_30 + iVar6 + 0xc) << (bVar1 & 0x1f) |
                uVar5 >> 0x20 - (bVar1 & 0x1f)) ^ 0x10000;
        uVar7 = uVar7 << (bVar1 & 0x1f) | *(uint *)((int)local_30 + iVar6) >> 0x20 - (bVar1 & 0x1f);
        iVar6 = *(uint *)((int)local_30 + iVar6) << (bVar1 & 0x1f);
      }
      goto LAB_00433478;
    }
    uVar5 = local_30[0] << 6 | 0x7fff0000;
  }
  iVar6 = 0;
  uVar7 = 0;
  uVar8 = 0;
LAB_00433478:
  *(int *)__return_storage_ptr__ = iVar6;
  *(uint *)((int)__return_storage_ptr__ + 4) = uVar7;
  *(uint *)((int)__return_storage_ptr__ + 8) = uVar8;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = ((ushort)param_1 & 0x8000) << 0x10 | uVar5;
  return __return_storage_ptr__;
}

