
ulonglong FUN_14000ed50(longlong *param_1,uint param_2)

{
  int *piVar1;
  char cVar2;
  longlong lVar3;
  undefined2 uVar4;
  ulonglong uVar5;
  ulonglong *puVar6;
  
  if (*(ushort *)(param_1 + 0x19) <= param_2) {
    return 0;
  }
  lVar3 = *param_1;
  if (param_1[0x14] != 0) {
    puVar6 = (ulonglong *)
             (param_1[0x14] + (ulonglong)(param_2 + *(ushort *)(param_1 + 0x19)) * 0x38);
    if (((~(uint)puVar6[1] & 0x202) == 0) && (*(char *)((longlong)puVar6 + 10) == '\x02')) {
      uVar5 = puVar6[2];
      cVar2 = *(char *)(lVar3 + 99);
      goto joined_r0x00014000edb2;
    }
    if (((uint)puVar6[1] & 1) == 0) {
      uVar5 = FUN_140033110(puVar6,2);
      cVar2 = *(char *)(lVar3 + 99);
      goto joined_r0x00014000edb2;
    }
  }
  uVar5 = 0;
  cVar2 = *(char *)(lVar3 + 99);
joined_r0x00014000edb2:
  if (cVar2 == '\0') {
    return uVar5;
  }
  if (*(int *)(lVar3 + 0xe4) == 0) {
    *(undefined1 *)(lVar3 + 99) = 0;
    *(undefined4 *)(lVar3 + 0x198) = 0;
    piVar1 = (int *)(lVar3 + 0x1a0);
    *piVar1 = *piVar1 + -1;
    if (*piVar1 == 0) {
      uVar4 = *(undefined2 *)(lVar3 + 0x1a6);
    }
    else {
      uVar4 = 0;
    }
    *(undefined2 *)(lVar3 + 0x1a4) = uVar4;
  }
  return 0;
}

