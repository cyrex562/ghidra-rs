
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __chk_fail(void)

{
  code *pcVar1;
  
                    /* WARNING: Does not return */
  pcVar1 = (code *)software_udf(0xfdee,0x21a08);
  (*pcVar1)();
}

