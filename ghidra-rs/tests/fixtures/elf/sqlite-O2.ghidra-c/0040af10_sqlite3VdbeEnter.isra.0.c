
void sqlite3VdbeEnter_isra_0(long param_1,uint param_2)

{
  int iVar1;
  undefined8 *puVar2;
  long *plVar3;
  int iVar4;
  
  if ((param_2 != 0) && (iVar1 = *(int *)(param_1 + 0x28), 0 < iVar1)) {
    iVar4 = 0;
    plVar3 = (long *)(*(long *)(param_1 + 0x20) + 8);
    do {
      if (((iVar4 != 1) && ((1 << ((byte)iVar4 & 0x1f) & param_2) != 0)) &&
         (puVar2 = (undefined8 *)*plVar3, puVar2 != (undefined8 *)0x0)) {
        *(undefined8 *)(puVar2[1] + 8) = *puVar2;
      }
      iVar4 = iVar4 + 1;
      plVar3 = plVar3 + 4;
    } while (iVar1 != iVar4);
  }
  return;
}

