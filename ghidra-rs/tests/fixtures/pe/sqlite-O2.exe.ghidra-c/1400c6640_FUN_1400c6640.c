
void FUN_1400c6640(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  uint uVar1;
  ulonglong uVar2;
  undefined8 *puVar3;
  ulonglong *puVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  puVar4 = (ulonglong *)*param_3;
  if (((~(uint)puVar4[1] & 0x202) == 0) && (*(char *)((longlong)puVar4 + 10) == '\x01')) {
    uVar2 = puVar4[2];
  }
  else if (((uint)puVar4[1] & 1) == 0) {
    uVar2 = FUN_140033110(puVar4,1);
    puVar4 = (ulonglong *)*param_3;
  }
  else {
    uVar2 = 0;
  }
  uVar5 = puVar4[1];
  if (((uVar5 & 2) == 0) || (*(char *)((longlong)puVar4 + 10) != '\x01')) {
    if ((uVar5 & 0x10) == 0) {
      uVar1 = 0;
      if ((uVar5 & 1) == 0) {
        uVar1 = FUN_1400330e0(puVar4,1);
      }
    }
    else {
      uVar1 = *(uint *)((longlong)puVar4 + 0xc);
      if ((uVar5 & 0x4000) != 0) {
        uVar1 = uVar1 + (int)*puVar4;
      }
    }
  }
  else {
    uVar1 = *(uint *)((longlong)puVar4 + 0xc);
  }
  if (uVar2 == 0) {
    return;
  }
  puVar3 = (undefined8 *)FUN_1400c8710(param_1,(longlong)(int)uVar1 + 1);
  if (puVar3 == (undefined8 *)0x0) {
    return;
  }
  if (0 < (int)uVar1) {
    if (uVar1 < 4) {
      uVar5 = 0;
    }
    else {
      uVar5 = 0;
      do {
        *(undefined *)((longlong)puVar3 + uVar5) = (&DAT_1400fd2b0)[*(byte *)(uVar2 + uVar5)];
        *(undefined *)((longlong)puVar3 + uVar5 + 1) =
             (&DAT_1400fd2b0)[*(byte *)(uVar2 + 1 + uVar5)];
        *(undefined *)((longlong)puVar3 + uVar5 + 2) =
             (&DAT_1400fd2b0)[*(byte *)(uVar2 + 2 + uVar5)];
        *(undefined *)((longlong)puVar3 + uVar5 + 3) =
             (&DAT_1400fd2b0)[*(byte *)(uVar2 + 3 + uVar5)];
        uVar5 = uVar5 + 4;
      } while ((uVar1 & 0x7ffffffc) != uVar5);
      if ((ulonglong)(uVar1 & 3) == 0) goto LAB_1400c6787;
    }
    uVar6 = 0;
    do {
      *(undefined *)((longlong)puVar3 + uVar6 + uVar5) =
           (&DAT_1400fd2b0)[*(byte *)(uVar2 + uVar5 + uVar6)];
      uVar6 = uVar6 + 1;
    } while ((uVar1 & 3) != uVar6);
  }
LAB_1400c6787:
  FUN_14000d700(param_1,puVar3,uVar1,'\x01',FUN_140002d50);
  return;
}

