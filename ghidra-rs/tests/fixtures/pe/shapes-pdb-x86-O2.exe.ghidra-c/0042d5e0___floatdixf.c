
float10 * __cdecl __floatdixf(float10 *__return_storage_ptr__,long64 param_1)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  float10 *pfVar4;
  byte bVar5;
  ushort uVar6;
  char cVar7;
  uint uVar8;
  uint in_stack_00000008;
  uint local_2c [7];
  
  pfVar4 = (float10 *)0x0;
  if (__return_storage_ptr__ != (float10 *)0x0 || in_stack_00000008 != 0) {
    local_2c[2] = 0;
    local_2c[1] = 0;
    uVar3 = (int)in_stack_00000008 >> 0x1f;
    uVar8 = ((uint)__return_storage_ptr__ ^ uVar3) - uVar3;
    local_2c[0] = ((in_stack_00000008 ^ uVar3) - uVar3) -
                  (uint)(((uint)__return_storage_ptr__ ^ uVar3) < uVar3);
    iVar1 = 0x1f;
    if (uVar8 != 0) {
      for (; uVar8 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if (local_2c[0] != 0) {
      for (; local_2c[0] >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar5 = (byte)iVar1 ^ 0x1f | 0x20;
    if (local_2c[0] != 0) {
      bVar5 = (byte)iVar2 ^ 0x1f;
    }
    uVar6 = (CONCAT11(bVar5 >> 3,bVar5) ^ 0x3f) & 0xcff;
    cVar7 = -(char)(uVar6 >> 8);
    pfVar4 = (float10 *)
             (uVar3 & 0x8000 |
             (*(int *)((int)local_2c + cVar7 + 4) << (bVar5 & 0x1f) |
             *(uint *)((int)local_2c + (int)cVar7) >> 0x20 - (bVar5 & 0x1f)) + 0x3fff +
             (CONCAT11(cVar7,(char)uVar6) & 0x7f));
  }
  return pfVar4;
}

