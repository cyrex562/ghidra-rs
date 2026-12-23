
/* WARNING: Removing unreachable block (ram,0x000108bc) */
/* WARNING: Removing unreachable block (ram,0x000108e8) */

undefined8 next_id(void)

{
  int *piVar1;
  int iVar2;
  
  piVar1 = next_id;
  iVar2 = *next_id;
  *next_id = iVar2 + 1;
  return CONCAT44(piVar1,iVar2 + 1);
}

