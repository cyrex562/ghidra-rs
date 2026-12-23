
float16 * __cdecl __extendsftf2(float16 *__return_storage_ptr__,float param_1)

{
  uint uVar1;
  byte bVar2;
  ushort uVar3;
  int iVar4;
  char cVar6;
  uint uVar5;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  float local_30;
  uint local_2c [7];
  
  local_30 = ABS(param_1);
  uVar5 = (int)local_30 - 0x800000;
  if (uVar5 < 0x7f000000) {
    uVar7 = ((uint)local_30 >> 7) + 0x3f800000;
  }
  else {
    if ((uint)local_30 < 0x7f800000) {
      if (local_30 == 0.0) {
        iVar8 = 0;
        uVar10 = 0;
        uVar9 = 0;
        uVar7 = 0;
      }
      else {
        uVar5 = 0x1f;
        if (local_30 != 0.0) {
          for (; (uint)local_30 >> uVar5 == 0; uVar5 = uVar5 - 1) {
          }
        }
        uVar10 = (uVar5 ^ 0x1f) + 0x38 & 0x3f;
        bVar2 = (char)uVar10 + 0x59;
        uVar3 = CONCAT11(bVar2 >> 3,bVar2) & 0xcff;
        bVar2 = (byte)uVar3;
        cVar6 = -(char)(uVar3 >> 8);
        uVar5 = (uint)CONCAT11(cVar6,bVar2);
        iVar8 = (int)cVar6;
        local_2c[2] = 0;
        local_2c[1] = 0;
        local_2c[0] = 0;
        uVar7 = *(uint *)((int)local_2c + iVar8 + 4);
        uVar9 = uVar7 << (bVar2 & 0x1f) | *(uint *)((int)local_2c + iVar8) >> 0x20 - (bVar2 & 0x1f);
        uVar7 = (0x3f81 - uVar10) * 0x10000 |
                (*(int *)((int)local_2c + iVar8 + 8) << (bVar2 & 0x1f) |
                uVar7 >> 0x20 - (bVar2 & 0x1f)) ^ 0x10000;
        uVar1 = *(uint *)((int)local_2c + iVar8 + -4);
        uVar10 = *(uint *)((int)local_2c + iVar8) << (bVar2 & 0x1f) | uVar1 >> 0x20 - (bVar2 & 0x1f)
        ;
        iVar8 = uVar1 << (bVar2 & 0x1f);
      }
      goto LAB_00433203;
    }
    uVar7 = (uint)local_30 >> 7 | 0x7fff0000;
  }
  uVar9 = (int)param_1 << 0x19;
  iVar8 = 0;
  uVar10 = 0;
LAB_00433203:
  iVar4 = movmskps(uVar5,ZEXT416((uint)param_1));
  *(int *)__return_storage_ptr__ = iVar8;
  *(uint *)((int)__return_storage_ptr__ + 4) = uVar10;
  *(uint *)((int)__return_storage_ptr__ + 8) = uVar9;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = iVar4 << 0x1f | uVar7;
  return __return_storage_ptr__;
}

