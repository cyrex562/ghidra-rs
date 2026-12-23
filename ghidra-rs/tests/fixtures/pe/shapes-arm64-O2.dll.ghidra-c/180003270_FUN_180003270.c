
void FUN_180003270(void)

{
  code *pcVar1;
  
                    /* WARNING: Does not return */
  pcVar1 = (code *)SoftwareBreakpoint(1,0x18000327c);
  (*pcVar1)();
}

