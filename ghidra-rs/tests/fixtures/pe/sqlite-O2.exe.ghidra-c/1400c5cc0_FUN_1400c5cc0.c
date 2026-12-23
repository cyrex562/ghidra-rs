
void FUN_1400c5cc0(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  ulonglong *puVar1;
  longlong *plVar2;
  byte *pbVar3;
  uint uVar4;
  byte bVar5;
  uint uVar6;
  
  puVar1 = (ulonglong *)*param_3;
  if (puVar1 != (ulonglong *)0x0) {
    if (((~(uint)puVar1[1] & 0x202) == 0) && (*(char *)((longlong)puVar1 + 10) == '\x01')) {
      pbVar3 = (byte *)puVar1[2];
    }
    else {
      if (((uint)puVar1[1] & 1) != 0) {
        return;
      }
      pbVar3 = (byte *)FUN_140033110(puVar1,1);
    }
    if (pbVar3 != (byte *)0x0) {
      bVar5 = *pbVar3;
      uVar6 = (uint)bVar5;
      if (bVar5 != 0) {
        if (0xbf < bVar5) {
          uVar4 = (uint)(byte)"destination database is in use"[(ulonglong)bVar5 + 4];
          bVar5 = pbVar3[1];
          if ((char)bVar5 < -0x40) {
            pbVar3 = pbVar3 + 2;
            do {
              uVar4 = uVar4 << 6 | (uint)(bVar5 & 0x3f);
              bVar5 = *pbVar3;
              pbVar3 = pbVar3 + 1;
            } while ((char)bVar5 < -0x40);
          }
          uVar6 = uVar4;
          if ((uVar4 & 0xfffff800) == 0xd800) {
            uVar6 = 0xfffd;
          }
          if (uVar4 < 0x80) {
            uVar6 = 0xfffd;
          }
          if ((uVar4 & 0xfffffffe) == 0xfffe) {
            uVar6 = 0xfffd;
          }
        }
        plVar2 = (longlong *)*param_1;
        if ((*(byte *)((longlong)plVar2 + 9) & 0x24) != 0) {
          FUN_140034420(plVar2,(longlong)(int)uVar6);
          return;
        }
        *plVar2 = (longlong)(int)uVar6;
        *(undefined2 *)(plVar2 + 1) = 4;
      }
    }
  }
  return;
}

