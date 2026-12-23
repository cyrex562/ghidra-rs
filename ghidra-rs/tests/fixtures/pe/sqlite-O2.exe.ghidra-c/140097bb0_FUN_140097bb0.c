
undefined8 FUN_140097bb0(longlong param_1,longlong param_2,undefined8 *param_3)

{
  int *piVar1;
  byte *pbVar2;
  undefined8 *puVar3;
  undefined1 uVar4;
  undefined8 uVar5;
  byte bVar6;
  longlong lVar7;
  
  piVar1 = *(int **)(param_2 + 0x20);
  if ((((piVar1 == (int *)0x0) || (*piVar1 != 1)) || ((*(byte *)(param_2 + 7) & 1) != 0)) ||
     ((*(byte *)(param_1 + 0x5e) & 1) != 0)) {
    return 0;
  }
  lVar7 = 0;
  do {
    bVar6 = *(byte *)(*(longlong *)(param_2 + 8) + lVar7);
    if (bVar6 == (&DAT_140105e84)[lVar7]) {
      if ((ulonglong)bVar6 == 0) {
        pbVar2 = (byte *)(piVar1 + 2);
        while( true ) {
          pbVar2 = *(byte **)pbVar2;
          bVar6 = *pbVar2;
          if (1 < bVar6 - 0xac) break;
          pbVar2 = pbVar2 + 0x10;
        }
        if (bVar6 == 0xaf) {
          bVar6 = pbVar2[2];
        }
        if (((bVar6 - 0x98 < 3) || (bVar6 == 0x74)) ||
           (((uVar4 = 2, bVar6 == 0xa6 &&
             (((pbVar2[6] & 0x10) == 0 && (*(longlong *)(pbVar2 + 0x40) != 0)))) &&
            (((longlong)*(short *)(pbVar2 + 0x30) < 0 ||
             ((lVar7 = *(longlong *)(*(longlong *)(pbVar2 + 0x40) + 8), lVar7 == 0 ||
              ((*(uint *)(lVar7 + 8 + (longlong)*(short *)(pbVar2 + 0x30) * 0x18) & 0xf) != 0)))))))
           ) {
          uVar5 = 1;
          uVar4 = 0;
        }
        else {
          uVar5 = 1;
        }
        goto LAB_140097d0e;
      }
    }
    else if ((&DAT_1400fd2b0)[bVar6] != (&DAT_1400fd2b0)[(byte)(&DAT_140105e84)[lVar7]]) {
      lVar7 = 0;
      do {
        bVar6 = *(byte *)(*(longlong *)(param_2 + 8) + lVar7);
        if (bVar6 == (&DAT_140105e88)[lVar7]) {
          if ((ulonglong)bVar6 == 0) {
            uVar4 = 1;
            uVar5 = 2;
LAB_140097d0e:
            puVar3 = FUN_14007f0d0(param_1,piVar1,0);
            *param_3 = puVar3;
            if (puVar3 != (undefined8 *)0x0) {
              *(undefined1 *)(puVar3 + 3) = uVar4;
            }
            return uVar5;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar6] != (&DAT_1400fd2b0)[(byte)(&DAT_140105e88)[lVar7]]) {
          return 0;
        }
        lVar7 = lVar7 + 1;
      } while( true );
    }
    lVar7 = lVar7 + 1;
  } while( true );
}

