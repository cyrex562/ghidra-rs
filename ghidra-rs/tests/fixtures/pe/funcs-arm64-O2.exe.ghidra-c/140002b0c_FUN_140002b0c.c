
void FUN_140002b0c(void)

{
  code *pcVar1;
  
                    /* WARNING: Does not return */
  pcVar1 = (code *)SoftwareBreakpoint(1,0x140002b18);
  (*pcVar1)();
}

