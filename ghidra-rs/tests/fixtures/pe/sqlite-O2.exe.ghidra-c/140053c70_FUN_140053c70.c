
uint FUN_140053c70(undefined8 *param_1)

{
  uint uVar1;
  longlong *plVar2;
  bool bVar3;
  uint uVar4;
  ulonglong uVar5;
  longlong lVar6;
  
  plVar2 = (longlong *)*param_1;
  if (*(char *)((longlong)plVar2 + 0xc5) == '\0') {
    uVar1 = *(uint *)((longlong)plVar2 + 0x2c);
    lVar6 = *(longlong *)(plVar2[4] + 0x18);
    *(undefined1 *)(plVar2 + 0xc) = *(undefined1 *)(lVar6 + 0x71);
    if (((*(byte *)(lVar6 + 0x72) & 1) == 0) &&
       (uVar4 = FUN_140043ae0(plVar2,0,param_1 + 1,(longlong *)0x0), uVar4 != 0)) {
LAB_140053d28:
      *(uint *)(param_1 + 3) = uVar4;
      *(int *)(param_1 + 6) = *(int *)(param_1 + 6) + 1;
      return uVar4;
    }
    uVar5 = (ulonglong)(int)plVar2[5];
    if (1 < (longlong)uVar5) {
      lVar6 = uVar5 * 0x20 + -8;
      do {
        if (((*(byte *)(*(longlong *)(plVar2[4] + lVar6) + 0x72) & 1) == 0) &&
           (uVar4 = FUN_140043ae0(plVar2,(ulonglong)((int)uVar5 - 1),param_1 + 1,(longlong *)0x0),
           uVar4 != 0)) goto LAB_140053d28;
        lVar6 = lVar6 + -0x20;
        bVar3 = 2 < uVar5;
        uVar5 = uVar5 - 1;
      } while (bVar3);
    }
    if ((uVar1 & 1) == 0) {
      *(byte *)((longlong)plVar2 + 0x2c) = *(byte *)((longlong)plVar2 + 0x2c) & 0xfe;
    }
    if (*(char *)((longlong)plVar2 + 0x6b) != '\0') {
      *(byte *)((longlong)plVar2 + 0x2c) = *(byte *)((longlong)plVar2 + 0x2c) | 0x10;
    }
  }
  return 0;
}

