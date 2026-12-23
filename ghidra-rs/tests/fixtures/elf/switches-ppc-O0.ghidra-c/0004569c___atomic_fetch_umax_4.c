
u32 __atomic_fetch_umax_4(u32 *ptr,u32 val)

{
  uint uVar1;
  u32 uVar2;
  undefined4 in_register_00000018;
  undefined4 in_register_00000020;
  char in_RESERVE;
  
  sync(0);
  do {
    uVar1 = *ptr;
    if (val < uVar1) break;
    if (in_RESERVE != '\0') {
      uVar2 = storeWordConditionalIndexed
                        (CONCAT44(in_register_00000020,val),0,CONCAT44(in_register_00000018,ptr));
      *ptr = uVar2;
    }
  } while (in_RESERVE == '\0' && uVar1 != val);
  sync(1);
  return uVar1;
}

