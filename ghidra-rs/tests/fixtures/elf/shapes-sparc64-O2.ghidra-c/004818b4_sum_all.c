
/* WARNING: Removing unreachable block (ram,0x004818b4) */
/* WARNING: Removing unreachable block (ram,0x00481910) */

longlong sum_all(int param_1)

{
  int iVar1;
  undefined1 *puVar2;
  undefined1 auStackX_887 [540];
  
  if (param_1 < 1) {
    iVar1 = 0;
  }
  else {
    iVar1 = 0;
    puVar2 = auStackX_887;
    do {
      iVar1 = *(int *)(puVar2 + 4) + iVar1;
      param_1 = param_1 + -1;
      puVar2 = puVar2 + 8;
    } while (param_1 != 0);
  }
  return (longlong)iVar1;
}

