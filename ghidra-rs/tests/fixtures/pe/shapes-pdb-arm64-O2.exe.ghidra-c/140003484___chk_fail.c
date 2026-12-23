
<NoType> __chk_fail(void)

{
  code *pcVar1;
  
                    /* WARNING: Does not return */
  pcVar1 = (code *)SoftwareBreakpoint(1,0x140003490);
  (*pcVar1)();
}

