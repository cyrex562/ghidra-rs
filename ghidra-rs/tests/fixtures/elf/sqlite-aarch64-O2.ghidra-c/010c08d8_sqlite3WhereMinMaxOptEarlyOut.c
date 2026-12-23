
void sqlite3WhereMinMaxOptEarlyOut(long param_1,long param_2)

{
  long *plVar1;
  undefined4 uVar2;
  int iVar3;
  long lVar4;
  int iVar5;
  undefined4 *puVar6;
  undefined8 *puVar7;
  
  if (((*(byte *)(param_2 + 0x44) >> 2 & 1) != 0) && (*(char *)(param_2 + 0x41) != '\0')) {
    lVar4 = (ulong)*(byte *)(param_2 + 0x40) + 1;
    puVar6 = (undefined4 *)(param_2 + (ulong)*(byte *)(param_2 + 0x40) * 0x60 + 0x368);
    do {
      lVar4 = lVar4 + -1;
      if (lVar4 < 1) {
        iVar3 = *(int *)(param_1 + 0x98);
        iVar5 = *(int *)(param_1 + 0x9c);
        uVar2 = *(undefined4 *)(param_2 + 0x34);
        goto LAB_010c0930;
      }
      plVar1 = (long *)(puVar6 + -8);
      puVar6 = puVar6 + -0x18;
    } while ((*(byte *)(*plVar1 + 0x28) >> 2 & 1) == 0);
    iVar3 = *(int *)(param_1 + 0x98);
    iVar5 = *(int *)(param_1 + 0x9c);
    uVar2 = *puVar6;
LAB_010c0930:
    if (iVar5 <= iVar3) {
      growOp3(param_1,0xb,0,uVar2,0);
      return;
    }
    puVar7 = (undefined8 *)(*(long *)(param_1 + 0x90) + (long)iVar3 * 0x18);
    *(int *)(param_1 + 0x98) = iVar3 + 1;
    *puVar7 = 0xb;
    *(undefined4 *)(puVar7 + 1) = uVar2;
    *(undefined4 *)((long)puVar7 + 0xc) = 0;
    puVar7[2] = 0;
  }
  return;
}

