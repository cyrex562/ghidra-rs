
u64 __bitreversedi2(u64 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar1 = (uint)(a >> 0x20);
  uVar3 = (uint)a;
                    /* Unresolved local var: u64 t@[???] */
  uVar1 = (((uVar1 >> 0x10) << 0x18 | (uVar1 >> 0x18) << 0x10) >> 0x10) +
          ((int)((a & 0xff000000ff) >> 0x20) << 8 | uVar1 >> 8 & 0xff) * 0x10000;
  uVar1 = uVar1 >> 4 & 0xf0f0f0f | (uVar1 & 0xf0f0f0f) << 4;
  uVar2 = uVar1 >> 2 & 0x33333333 | (uVar1 & 0x33333333) << 2;
  uVar1 = (((uVar3 >> 0x10) << 0x18 | (uVar3 >> 0x18) << 0x10) >> 0x10) +
          ((int)(a & 0xff000000ff) << 8 | uVar3 >> 8 & 0xff) * 0x10000;
  uVar1 = uVar1 >> 4 & 0xf0f0f0f | (uVar1 & 0xf0f0f0f) << 4;
  uVar1 = uVar1 >> 2 & 0x33333333 | (uVar1 & 0x33333333) << 2;
  return CONCAT44(uVar1 >> 1 & 0x55555555 | (uVar1 & 0x55555555) << 1,
                  uVar2 >> 1 & 0x55555555 | (uVar2 & 0x55555555) << 1);
}

