
c_imaxdiv_t * imaxdiv(c_imaxdiv_t *__return_storage_ptr__,i64 a,i64 b)

{
  undefined4 unaff__r27;
  undefined4 unaff__r28;
  undefined4 unaff__r29;
  i64 iVar1;
  undefined4 in_stack_ffffffe8;
  
  iVar1 = __divdi3(CONCAT44(in_stack_ffffffe8,unaff__r27),CONCAT44(unaff__r28,unaff__r29));
  return (c_imaxdiv_t *)((ulonglong)iVar1 >> 0x20);
}

