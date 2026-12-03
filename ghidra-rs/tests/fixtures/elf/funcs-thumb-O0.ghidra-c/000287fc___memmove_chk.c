
____u8 __memmove_chk(____u8 dest,____const_u8 src,usize n,usize dest_n)

{
  code *pcVar1;
  ____u8 puVar2;
  
  if (dest_n < n) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)software_udf(0xfdee,0x28814);
    (*pcVar1)();
  }
  puVar2 = memmoveFast(dest,src,n);
  return puVar2;
}

