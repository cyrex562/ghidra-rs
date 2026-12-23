
void groupConcatValue(long *param_1)

{
  bool bVar1;
  long lVar2;
  undefined8 uVar3;
  undefined4 uVar4;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    lVar2 = createAggContext(param_1,0);
  }
  else {
    lVar2 = *(long *)(param_1[2] + 0x10);
  }
  if (lVar2 != 0) {
    if (*(char *)(lVar2 + 0x1c) == '\a') {
      lVar2 = *param_1;
      if ((*(ushort *)(lVar2 + 8) & 0x2400) == 0) {
        *(undefined2 *)(lVar2 + 8) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull();
        lVar2 = *param_1;
      }
      lVar2 = *(long *)(lVar2 + 0x28);
      *(undefined4 *)((long)param_1 + 0x24) = 7;
      if ((*(char *)(lVar2 + 99) == '\0') && (*(char *)(lVar2 + 100) == '\0')) {
        *(undefined1 *)(lVar2 + 99) = 1;
        if (0 < *(int *)(lVar2 + 0xdc)) {
          *(undefined4 *)(lVar2 + 400) = 1;
        }
        *(undefined2 *)(lVar2 + 0x19c) = 0;
        *(int *)(lVar2 + 0x198) = *(int *)(lVar2 + 0x198) + 1;
        if (*(long *)(lVar2 + 0x158) != 0) {
          *(undefined4 *)(*(long *)(lVar2 + 0x158) + 0x18) = 7;
        }
      }
    }
    else {
      if (*(char *)(lVar2 + 0x1c) != '\x12') {
        if (*(uint *)(lVar2 + 0x18) == 0) {
          uVar4 = 0;
          uVar3 = 0;
        }
        else {
          *(undefined1 *)(*(long *)(lVar2 + 8) + (ulong)*(uint *)(lVar2 + 0x18)) = 0;
          uVar3 = *(undefined8 *)(lVar2 + 8);
          uVar4 = *(undefined4 *)(lVar2 + 0x18);
        }
        setResultStrOrError(param_1,uVar3,uVar4,1,0xffffffffffffffff);
        return;
      }
      lVar2 = *param_1;
      *(undefined4 *)((long)param_1 + 0x24) = 0x12;
      if (*(long *)(lVar2 + 0x28) == 0) {
        bVar1 = false;
      }
      else {
        bVar1 = *(int *)(*(long *)(lVar2 + 0x28) + 0x88) < 0x16;
      }
      if (((*(ushort *)(lVar2 + 8) & 0x2400) != 0) || (*(int *)(lVar2 + 0x20) != 0)) {
        vdbeMemClear(lVar2);
      }
      *(undefined8 *)(lVar2 + 0x30) = 0;
      *(char **)(lVar2 + 0x10) = "string or blob too big";
      *(undefined4 *)(lVar2 + 0xc) = 0x16;
      *(undefined2 *)(lVar2 + 8) = 0xa02;
      *(undefined1 *)(lVar2 + 10) = 1;
      if (((bVar1) && (*(long *)(lVar2 + 0x28) != 0)) &&
         (lVar2 = *(long *)(*(long *)(lVar2 + 0x28) + 0x158), lVar2 != 0)) {
        *(undefined4 *)(lVar2 + 0x18) = 0x12;
        *(int *)(lVar2 + 0x30) = *(int *)(lVar2 + 0x30) + 1;
      }
    }
  }
  return;
}

