
longlong FUN_140042900(longlong *param_1,undefined8 param_2,undefined8 param_3,ulonglong param_4)

{
  ushort *puVar1;
  longlong *plVar2;
  longlong *plVar3;
  ushort *puVar4;
  longlong lVar5;
  undefined8 uVar6;
  ushort *puVar7;
  longlong lVar8;
  uint uVar9;
  ushort *puVar10;
  ushort uVar11;
  ushort *puVar12;
  ushort *local_38;
  ushort *puStack_30;
  
  puVar10 = (ushort *)*param_1;
  puVar1 = (ushort *)param_1[1];
  if ((ulonglong)((longlong)puVar1 - (longlong)puVar10) < 3) {
    if ((longlong)puVar1 - (longlong)puVar10 != 2) {
      return 0;
    }
  }
  else {
    uVar11 = (byte)puVar10[1] ^ 0x54 | *puVar10 ^ 0x7066;
    param_4 = (ulonglong)uVar11;
    if (uVar11 == 0) {
      puVar10 = (ushort *)((longlong)puVar10 + 3);
      *param_1 = (longlong)puVar10;
      plVar2 = (longlong *)param_1[0x266];
      lVar5 = plVar2[1];
      plVar3 = plVar2;
      if (0xfffffffffffff00f < lVar5 - 0xfd0U) {
LAB_140042a90:
        plVar3[1] = lVar5 + 0x20;
        *(undefined2 *)((longlong)plVar3 + lVar5 + 0x18) = 0x4008;
        *(byte *)((longlong)plVar3 + lVar5 + 0x1a) =
             *(byte *)((longlong)plVar3 + lVar5 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar3 + lVar5 + 0x10) = &PTR_FUN_140063e40;
        *(undefined **)((longlong)plVar3 + lVar5 + 0x20) = &DAT_140065b34;
        *(undefined8 *)((longlong)plVar3 + lVar5 + 0x28) = 4;
        return (longlong)plVar3 + lVar5 + 0x10;
      }
      uVar6 = 0x1000;
      plVar3 = malloc(0x1000);
      if (plVar3 != (longlong *)0x0) {
        *plVar3 = (longlong)plVar2;
        plVar3[1] = 0;
        param_1[0x266] = (longlong)plVar3;
        lVar5 = 0;
        goto LAB_140042a90;
      }
      goto LAB_140042c5c;
    }
  }
  if (*puVar10 == 0x7066) {
    puVar12 = puVar10 + 1;
    *param_1 = (longlong)puVar12;
    if ((puVar12 != puVar1) && ((char)*puVar12 == 'r')) {
      puVar12 = (ushort *)((longlong)puVar10 + 3);
      *param_1 = (longlong)puVar12;
      puVar10 = puVar12;
    }
    if ((puVar12 != puVar1) && ((char)*puVar12 == 'V')) {
      puVar12 = (ushort *)((longlong)puVar12 + 1);
      *param_1 = (longlong)puVar12;
    }
    if ((puVar12 != puVar1) && ((char)*puVar12 == 'K')) {
      puVar12 = (ushort *)((longlong)puVar12 + 1);
      *param_1 = (longlong)puVar12;
    }
    puVar4 = puVar12;
    if ((puVar1 == puVar12) || (9 < (int)(char)*puVar12 - 0x30U)) {
      lVar8 = 0;
      puVar12 = (ushort *)0x0;
    }
    else {
      puVar7 = puVar12;
      do {
        uVar9 = (int)(char)*puVar4 - 0x30;
        puVar10 = (ushort *)(ulonglong)uVar9;
        if (9 < uVar9) goto LAB_140042a31;
        puVar4 = (ushort *)((longlong)puVar4 + 1);
        *param_1 = (longlong)puVar4;
        puVar7 = (ushort *)((longlong)puVar7 + 1);
      } while (puVar4 != puVar1);
      puVar7 = puVar1;
LAB_140042a31:
      lVar8 = (longlong)puVar7 - (longlong)puVar12;
    }
    if ((puVar4 != puVar1) && ((char)*puVar4 == '_')) {
      *param_1 = (longlong)((longlong)puVar4 + 1);
      plVar2 = (longlong *)param_1[0x266];
      lVar5 = plVar2[1];
      plVar3 = plVar2;
      if (lVar5 - 0xfd0U < 0xfffffffffffff010) {
        uVar6 = 0x1000;
        plVar3 = malloc(0x1000);
        if (plVar3 == (longlong *)0x0) {
LAB_140042c5c:
                    /* WARNING: Subroutine does not return */
          FUN_140005b00(uVar6,lVar5,puVar10,param_4);
        }
        *plVar3 = (longlong)plVar2;
        plVar3[1] = 0;
        param_1[0x266] = (longlong)plVar3;
        lVar5 = 0;
      }
      plVar3[1] = lVar5 + 0x20;
      *(undefined2 *)((longlong)plVar3 + lVar5 + 0x18) = 0x4043;
      *(byte *)((longlong)plVar3 + lVar5 + 0x1a) =
           *(byte *)((longlong)plVar3 + lVar5 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar3 + lVar5 + 0x10) = &PTR_FUN_140065b50;
      *(ushort **)((longlong)plVar3 + lVar5 + 0x20) = puVar12;
      *(longlong *)((longlong)plVar3 + lVar5 + 0x28) = lVar8;
      return (longlong)plVar3 + lVar5 + 0x10;
    }
  }
  else if (*puVar10 == 0x4c66) {
    puVar10 = puVar10 + 1;
    *param_1 = (longlong)puVar10;
    if ((puVar1 != puVar10) && ((int)(char)*puVar10 - 0x30U < 10)) {
      puVar12 = puVar10;
      do {
        if (9 < (int)(char)*puVar12 - 0x30U) {
          puVar4 = puVar12;
          goto LAB_140042b87;
        }
        puVar12 = (ushort *)((longlong)puVar12 + 1);
        *param_1 = (longlong)puVar12;
      } while (puVar12 != puVar1);
      puVar4 = puVar1;
LAB_140042b87:
      if (puVar4 == puVar10) {
        return 0;
      }
      if (puVar12 == puVar1) {
        return 0;
      }
      if ((char)*puVar12 == 'p') {
        puVar4 = (ushort *)((longlong)puVar12 + 1);
        *param_1 = (longlong)puVar4;
        if ((puVar4 != puVar1) && (*(char *)puVar4 == 'r')) {
          puVar4 = puVar12 + 1;
          *param_1 = (longlong)puVar4;
          puVar12 = puVar4;
        }
        if ((puVar4 != puVar1) && ((char)*puVar4 == 'V')) {
          puVar4 = (ushort *)((longlong)puVar4 + 1);
          *param_1 = (longlong)puVar4;
        }
        if ((puVar4 != puVar1) && ((char)*puVar4 == 'K')) {
          puVar4 = (ushort *)((longlong)puVar4 + 1);
          *param_1 = (longlong)puVar4;
        }
        if ((puVar1 == puVar4) ||
           (uVar9 = (int)(char)*puVar4 - 0x30, puVar10 = (ushort *)(ulonglong)uVar9, 9 < uVar9)) {
          local_38 = (ushort *)0x0;
          puStack_30 = (ushort *)0x0;
          puVar7 = puVar4;
        }
        else {
          puVar10 = puVar4;
          puVar12 = puVar4;
          do {
            if (9 < (int)(char)*puVar10 - 0x30U) goto LAB_140042c1c;
            puVar10 = (ushort *)((longlong)puVar10 + 1);
            *param_1 = (longlong)puVar10;
            puVar12 = (ushort *)((longlong)puVar12 + 1);
          } while (puVar10 != puVar1);
          puVar12 = puVar1;
LAB_140042c1c:
          puVar12 = (ushort *)((longlong)puVar12 - (longlong)puVar4);
          puVar7 = puVar10;
          local_38 = puVar4;
          puStack_30 = puVar12;
        }
        if ((puVar7 != puVar1) && ((char)*puVar7 == '_')) {
          *param_1 = (longlong)((longlong)puVar7 + 1);
          lVar5 = FUN_140049250((longlong)param_1,&local_38,puVar10,puVar12);
          return lVar5;
        }
      }
    }
  }
  return 0;
}

