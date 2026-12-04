
undefined1 * FUN_140041550(longlong *param_1,char param_2,char *param_3,char *param_4)

{
  longlong *plVar1;
  undefined1 *puVar2;
  longlong *plVar3;
  ushort *puVar4;
  char *pcVar5;
  char *pcVar6;
  longlong lVar7;
  undefined8 uVar8;
  longlong lVar9;
  undefined **ppuVar10;
  char *pcVar11;
  ushort uVar12;
  
  puVar4 = (ushort *)*param_1;
  ppuVar10 = (undefined **)(param_1[1] - (longlong)puVar4);
  if (ppuVar10 < (undefined **)0x3) {
    if (ppuVar10 == (undefined **)0x2) goto LAB_1400415a2;
  }
  else {
    ppuVar10 = (undefined **)(ulonglong)(*puVar4 ^ 0x7273);
    uVar12 = (byte)puVar4[1] ^ 0x4e | (ushort)(*puVar4 ^ 0x7273);
    param_3 = (char *)(ulonglong)uVar12;
    if (uVar12 == 0) {
      *param_1 = (longlong)puVar4 + 3;
      pcVar5 = FUN_140048540(param_1,ppuVar10,(char *)0x0,param_4);
      if (pcVar5 == (char *)0x0) {
        return (undefined1 *)0x0;
      }
      if (((char *)param_1[1] != (char *)*param_1) && (*(char *)*param_1 == 'I')) {
        lVar7 = FUN_14003c150(param_1,(longlong *)0x0,(longlong *)param_3,(longlong *)param_4);
        if (lVar7 == 0) {
          return (undefined1 *)0x0;
        }
        plVar1 = (longlong *)param_1[0x266];
        lVar9 = plVar1[1];
        ppuVar10 = (undefined **)(lVar9 - 0xfd0);
        plVar3 = plVar1;
        if (ppuVar10 < (undefined **)0xfffffffffffff010) {
          uVar8 = 0x1000;
          plVar3 = malloc(0x1000);
          if (plVar3 == (longlong *)0x0) goto LAB_140041b72;
          *plVar3 = (longlong)plVar1;
          plVar3[1] = 0;
          param_1[0x266] = (longlong)plVar3;
          lVar9 = 0;
        }
        plVar3[1] = lVar9 + 0x20;
        *(undefined2 *)((longlong)plVar3 + lVar9 + 0x18) = 0x402d;
        *(byte *)((longlong)plVar3 + lVar9 + 0x1a) =
             *(byte *)((longlong)plVar3 + lVar9 + 0x1a) & 0xf0 | 5;
        ppuVar10 = &PTR_FUN_140064138;
        *(undefined ***)((longlong)plVar3 + lVar9 + 0x10) = &PTR_FUN_140064138;
        *(char **)((longlong)plVar3 + lVar9 + 0x20) = pcVar5;
        pcVar5 = (char *)((longlong)plVar3 + lVar9 + 0x10);
        *(longlong *)((longlong)plVar3 + lVar9 + 0x28) = lVar7;
      }
      while ((pcVar11 = (char *)*param_1, pcVar11 == (char *)param_1[1] || (*pcVar11 != 'E'))) {
        lVar7 = FUN_140048650(param_1,ppuVar10,param_3,param_4);
        if (lVar7 == 0) {
          return (undefined1 *)0x0;
        }
        plVar1 = (longlong *)param_1[0x266];
        lVar9 = plVar1[1];
        plVar3 = plVar1;
        if (lVar9 - 0xfd0U < 0xfffffffffffff010) {
          uVar8 = 0x1000;
          plVar3 = malloc(0x1000);
          if (plVar3 == (longlong *)0x0) goto LAB_140041b72;
          *plVar3 = (longlong)plVar1;
          plVar3[1] = 0;
          param_1[0x266] = (longlong)plVar3;
          lVar9 = 0;
        }
        plVar3[1] = lVar9 + 0x20;
        *(undefined2 *)((longlong)plVar3 + lVar9 + 0x18) = 0x4017;
        *(byte *)((longlong)plVar3 + lVar9 + 0x1a) =
             *(byte *)((longlong)plVar3 + lVar9 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar3 + lVar9 + 0x10) = &PTR_FUN_140063588;
        *(char **)((longlong)plVar3 + lVar9 + 0x20) = pcVar5;
        pcVar5 = (char *)((longlong)plVar3 + lVar9 + 0x10);
        *(longlong *)((longlong)plVar3 + lVar9 + 0x28) = lVar7;
      }
      *param_1 = (longlong)(pcVar11 + 1);
      puVar2 = FUN_140048740(param_1,ppuVar10,param_3,param_4);
      if (puVar2 == (undefined1 *)0x0) {
        return (undefined1 *)0x0;
      }
      plVar1 = (longlong *)param_1[0x266];
      lVar7 = plVar1[1];
      ppuVar10 = (undefined **)(lVar7 - 0xfd0);
      plVar3 = plVar1;
      if (ppuVar10 < (undefined **)0xfffffffffffff010) {
        uVar8 = 0x1000;
        plVar3 = malloc(0x1000);
        if (plVar3 == (longlong *)0x0) goto LAB_140041b72;
        *plVar3 = (longlong)plVar1;
        plVar3[1] = 0;
        param_1[0x266] = (longlong)plVar3;
        lVar7 = 0;
      }
      plVar3[1] = lVar7 + 0x20;
      lVar9 = (longlong)plVar3 + lVar7;
      *(undefined2 *)((longlong)plVar3 + lVar7 + 0x18) = 0x4017;
      *(byte *)((longlong)plVar3 + lVar7 + 0x1a) =
           *(byte *)((longlong)plVar3 + lVar7 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar3 + lVar7 + 0x10) = &PTR_FUN_140063588;
      goto LAB_140041b50;
    }
LAB_1400415a2:
    if (*puVar4 == 0x7273) {
      puVar4 = puVar4 + 1;
      *param_1 = (longlong)puVar4;
      if (((ushort *)param_1[1] == puVar4) || (9 < (int)(char)*puVar4 - 0x30U)) {
        pcVar5 = FUN_140048540(param_1,ppuVar10,param_3,param_4);
        if (pcVar5 == (char *)0x0) {
          return (undefined1 *)0x0;
        }
        if (((char *)param_1[1] != (char *)*param_1) && (*(char *)*param_1 == 'I')) {
          lVar7 = FUN_14003c150(param_1,(longlong *)0x0,(longlong *)param_3,(longlong *)param_4);
          if (lVar7 == 0) {
            return (undefined1 *)0x0;
          }
          plVar1 = (longlong *)param_1[0x266];
          lVar9 = plVar1[1];
          ppuVar10 = (undefined **)(lVar9 - 0xfd0);
          plVar3 = plVar1;
          if (ppuVar10 < (undefined **)0xfffffffffffff010) {
            uVar8 = 0x1000;
            plVar3 = malloc(0x1000);
            if (plVar3 == (longlong *)0x0) goto LAB_140041b72;
            *plVar3 = (longlong)plVar1;
            plVar3[1] = 0;
            param_1[0x266] = (longlong)plVar3;
            lVar9 = 0;
          }
          plVar3[1] = lVar9 + 0x20;
          *(undefined2 *)((longlong)plVar3 + lVar9 + 0x18) = 0x402d;
          *(byte *)((longlong)plVar3 + lVar9 + 0x1a) =
               *(byte *)((longlong)plVar3 + lVar9 + 0x1a) & 0xf0 | 5;
          ppuVar10 = &PTR_FUN_140064138;
          *(undefined ***)((longlong)plVar3 + lVar9 + 0x10) = &PTR_FUN_140064138;
          *(char **)((longlong)plVar3 + lVar9 + 0x20) = pcVar5;
          pcVar5 = (char *)((longlong)plVar3 + lVar9 + 0x10);
          *(longlong *)((longlong)plVar3 + lVar9 + 0x28) = lVar7;
        }
      }
      else {
        pcVar5 = (char *)FUN_140048650(param_1,ppuVar10,param_3,param_4);
        if (pcVar5 == (char *)0x0) {
          return (undefined1 *)0x0;
        }
        pcVar11 = (char *)0x0;
        while( true ) {
          if (pcVar11 == (char *)0x0) {
            if (param_2 != '\0') {
              plVar1 = (longlong *)param_1[0x266];
              lVar7 = plVar1[1];
              plVar3 = plVar1;
              if (lVar7 - 0xfd0U < 0xfffffffffffff010) {
                uVar8 = 0x1000;
                plVar3 = malloc(0x1000);
                if (plVar3 == (longlong *)0x0) goto LAB_140041b72;
                *plVar3 = (longlong)plVar1;
                plVar3[1] = 0;
                param_1[0x266] = (longlong)plVar3;
                lVar7 = 0;
              }
              plVar3[1] = lVar7 + 0x20;
              *(undefined2 *)((longlong)plVar3 + lVar7 + 0x18) = 0x402e;
              *(byte *)((longlong)plVar3 + lVar7 + 0x1a) =
                   *(byte *)((longlong)plVar3 + lVar7 + 0x1a) & 0xf0 | 5;
              *(undefined ***)((longlong)plVar3 + lVar7 + 0x10) = &PTR_FUN_140063858;
              *(char **)((longlong)plVar3 + lVar7 + 0x20) = pcVar5;
              pcVar5 = (char *)((longlong)plVar3 + lVar7 + 0x10);
            }
          }
          else {
            plVar1 = (longlong *)param_1[0x266];
            lVar7 = plVar1[1];
            plVar3 = plVar1;
            if (lVar7 - 0xfd0U < 0xfffffffffffff010) {
              uVar8 = 0x1000;
              plVar3 = malloc(0x1000);
              if (plVar3 == (longlong *)0x0) goto LAB_140041b72;
              *plVar3 = (longlong)plVar1;
              plVar3[1] = 0;
              param_1[0x266] = (longlong)plVar3;
              lVar7 = 0;
            }
            plVar3[1] = lVar7 + 0x20;
            *(undefined2 *)((longlong)plVar3 + lVar7 + 0x18) = 0x4017;
            *(byte *)((longlong)plVar3 + lVar7 + 0x1a) =
                 *(byte *)((longlong)plVar3 + lVar7 + 0x1a) & 0xf0 | 5;
            *(undefined ***)((longlong)plVar3 + lVar7 + 0x10) = &PTR_FUN_140063588;
            *(char **)((longlong)plVar3 + lVar7 + 0x20) = pcVar11;
            *(char **)((longlong)plVar3 + lVar7 + 0x28) = pcVar5;
            pcVar5 = (char *)((longlong)plVar3 + lVar7 + 0x10);
          }
          pcVar11 = (char *)*param_1;
          if ((pcVar11 != (char *)param_1[1]) && (*pcVar11 == 'E')) break;
          pcVar6 = (char *)FUN_140048650(param_1,ppuVar10,param_3,param_4);
          pcVar11 = pcVar5;
          pcVar5 = pcVar6;
          if (pcVar6 == (char *)0x0) {
            return (undefined1 *)0x0;
          }
        }
        *param_1 = (longlong)(pcVar11 + 1);
      }
      puVar2 = FUN_140048740(param_1,ppuVar10,param_3,param_4);
      if (puVar2 == (undefined1 *)0x0) {
        return (undefined1 *)0x0;
      }
      plVar1 = (longlong *)param_1[0x266];
      lVar7 = plVar1[1];
      ppuVar10 = (undefined **)(lVar7 - 0xfd0);
      plVar3 = plVar1;
      if (ppuVar10 < (undefined **)0xfffffffffffff010) {
        uVar8 = 0x1000;
        plVar3 = malloc(0x1000);
        if (plVar3 == (longlong *)0x0) goto LAB_140041b72;
        *plVar3 = (longlong)plVar1;
        plVar3[1] = 0;
        param_1[0x266] = (longlong)plVar3;
        lVar7 = 0;
      }
      plVar3[1] = lVar7 + 0x20;
      lVar9 = (longlong)plVar3 + lVar7;
      *(undefined2 *)((longlong)plVar3 + lVar7 + 0x18) = 0x4017;
      *(byte *)((longlong)plVar3 + lVar7 + 0x1a) =
           *(byte *)((longlong)plVar3 + lVar7 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar3 + lVar7 + 0x10) = &PTR_FUN_140063588;
LAB_140041b50:
      *(char **)((longlong)plVar3 + lVar7 + 0x20) = pcVar5;
      *(undefined1 **)((longlong)plVar3 + lVar7 + 0x28) = puVar2;
      return (undefined1 *)(lVar9 + 0x10);
    }
  }
  puVar2 = FUN_140048740(param_1,ppuVar10,param_3,param_4);
  if (param_2 == '\x01' && puVar2 != (undefined1 *)0x0) {
    plVar1 = (longlong *)param_1[0x266];
    lVar7 = plVar1[1];
    plVar3 = plVar1;
    if (lVar7 - 0xfd0U < 0xfffffffffffff010) {
      uVar8 = 0x1000;
      plVar3 = malloc(0x1000);
      if (plVar3 == (longlong *)0x0) {
LAB_140041b72:
                    /* WARNING: Subroutine does not return */
        FUN_1400030f0(uVar8,ppuVar10,param_3,param_4);
      }
      *plVar3 = (longlong)plVar1;
      plVar3[1] = 0;
      param_1[0x266] = (longlong)plVar3;
      lVar7 = 0;
    }
    plVar3[1] = lVar7 + 0x20;
    *(undefined2 *)((longlong)plVar3 + lVar7 + 0x18) = 0x402e;
    *(byte *)((longlong)plVar3 + lVar7 + 0x1a) =
         *(byte *)((longlong)plVar3 + lVar7 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar3 + lVar7 + 0x10) = &PTR_FUN_140063858;
    *(undefined1 **)((longlong)plVar3 + lVar7 + 0x20) = puVar2;
    puVar2 = (undefined1 *)((longlong)plVar3 + lVar7 + 0x10);
  }
  return puVar2;
}

