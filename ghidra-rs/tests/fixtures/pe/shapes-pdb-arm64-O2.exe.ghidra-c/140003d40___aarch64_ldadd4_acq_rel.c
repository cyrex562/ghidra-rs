
/* WARNING: Removing unreachable block (ram,0x000140003d48) */

undefined1 __aarch64_ldadd4_acq_rel(void)

{
  int iVar1;
  char cVar2;
  bool bVar3;
  int in_w0;
  int *in_x1;
  
  do {
    iVar1 = *in_x1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(in_x1,0x10);
    if (bVar3) {
      *in_x1 = iVar1 + in_w0;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return (char)iVar1;
}

