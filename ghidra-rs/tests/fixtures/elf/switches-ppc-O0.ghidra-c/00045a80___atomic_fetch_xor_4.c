
u32 __atomic_fetch_xor_4(u32 *ptr,u32 val)

{
  uint uVar1;
  u32 uVar2;
  undefined4 in_register_00000018;
  undefined4 in_register_00000020;
  char in_RESERVE;
  byte in_cr0;
  
  sync(0);
  do {
    uVar1 = *ptr;
    if (in_RESERVE != '\0') {
      uVar2 = storeWordConditionalIndexed
                        (CONCAT44(in_register_00000020,val) ^ (ulonglong)uVar1,0,
                         CONCAT44(in_register_00000018,ptr));
      *ptr = uVar2;
      in_cr0 = 2;
    }
  } while (!(bool)(in_cr0 >> 1 & 1));
  sync(1);
  return uVar1;
}

