
____u8 __memcpy_chk(____u8 dest,____const_u8 src,usize n,usize dest_n)

{
  code *pcVar1;
  ____u8 puVar2;
  
  if (dest_n < n) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)software_udf(0xfdee,0x28830);
    (*pcVar1)();
  }
  puVar2 = memcpyFast(dest,src,n);
  return puVar2;
}

