
/* WARNING: Removing unreachable block (ram,0x00010248) */

undefined8 FUN_00010248(void)

{
  char *pcVar1;
  char *unaff_i0;
  char *unaff_i1;
  char *pcVar2;
  char cVar3;
  
  pcVar1 = unaff_i1;
  FUN_00010248();
  pcVar2 = (char *)0x1;
  if (pcVar1 + 1 != (char *)0x0 && pcVar1 != (char *)0x0) {
    pcVar2 = pcVar1 + 1;
  }
  do {
    cVar3 = *unaff_i1;
    if ((byte)(cVar3 + 0x9fU) < 0x1a) {
      cVar3 = cVar3 + -0x20;
    }
    *unaff_i0 = cVar3;
    pcVar2 = pcVar2 + -1;
    unaff_i0 = unaff_i0 + 1;
    unaff_i1 = unaff_i1 + 1;
  } while (pcVar2 != (char *)0x0);
  return CONCAT44(unaff_i1,unaff_i0);
}

