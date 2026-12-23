
void FUN_1400c67b0(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  byte bVar1;
  ulonglong *puVar2;
  ulonglong uVar3;
  uint uVar4;
  byte *pbVar5;
  char *pcVar6;
  char *pcVar7;
  uint uVar8;
  
  pbVar5 = (byte *)FUN_14000d060((ulonglong *)*param_3);
  puVar2 = (ulonglong *)*param_3;
  uVar3 = puVar2[1];
  if (((uVar3 & 2) == 0) || (*(char *)((longlong)puVar2 + 10) != '\x01')) {
    if ((uVar3 & 0x10) == 0) {
      uVar4 = 0;
      if ((uVar3 & 1) == 0) {
        uVar4 = FUN_1400330e0(puVar2,1);
      }
    }
    else {
      uVar4 = *(uint *)((longlong)puVar2 + 0xc);
      if ((uVar3 & 0x4000) != 0) {
        uVar4 = uVar4 + (int)*puVar2;
      }
    }
  }
  else {
    uVar4 = *(uint *)((longlong)puVar2 + 0xc);
  }
  pcVar6 = (char *)FUN_1400c8710(param_1,(longlong)(int)uVar4 * 2 + 1);
  if (pcVar6 == (char *)0x0) {
    return;
  }
  pcVar7 = pcVar6;
  if (0 < (int)uVar4) {
    if (uVar4 != 1) {
      uVar8 = uVar4 & 0x7ffffffe;
      do {
        bVar1 = *pbVar5;
        *pcVar7 = "0123456789ABCDEF%!.20e"[bVar1 >> 4];
        pcVar7[1] = "0123456789ABCDEF%!.20e"[bVar1 & 0xf];
        bVar1 = pbVar5[1];
        pcVar7[2] = "0123456789ABCDEF%!.20e"[bVar1 >> 4];
        pcVar7[3] = "0123456789ABCDEF%!.20e"[bVar1 & 0xf];
        pcVar7 = pcVar7 + 4;
        pbVar5 = pbVar5 + 2;
        uVar8 = uVar8 - 2;
      } while (uVar8 != 0);
      if ((uVar4 & 1) == 0) goto LAB_1400c68cc;
    }
    bVar1 = *pbVar5;
    *pcVar7 = "0123456789ABCDEF%!.20e"[bVar1 >> 4];
    pcVar7[1] = "0123456789ABCDEF%!.20e"[bVar1 & 0xf];
    pcVar7 = pcVar7 + 2;
  }
LAB_1400c68cc:
  *pcVar7 = '\0';
  FUN_14000d700(param_1,(undefined8 *)pcVar6,uVar4 * 2,'\x01',FUN_140002d50);
  return;
}

