
uint FUN_14000bf60(longlong *param_1,int param_2)

{
  undefined8 *puVar1;
  longlong *plVar2;
  longlong lVar3;
  uint uVar4;
  code *pcVar5;
  
  lVar3 = param_1[2];
  if ((char)lVar3 == '\0') {
    return 0;
  }
  puVar1 = (undefined8 *)param_1[1];
  puVar1[1] = *param_1;
  if ((char)lVar3 != '\x02') goto LAB_14000c064;
  plVar2 = (longlong *)*puVar1;
  uVar4 = *(uint *)(plVar2 + 6);
  if (uVar4 == 0) {
    *(int *)((longlong)plVar2 + 0x84) = *(int *)((longlong)plVar2 + 0x84) + 1;
    if (((*(char *)((longlong)plVar2 + 0x15) != '\x02') || ((char)plVar2[1] == '\0')) ||
       (*(char *)((longlong)plVar2 + 9) != '\x01')) {
      uVar4 = FUN_140026790(plVar2,(uint)*(byte *)(plVar2 + 3),1);
      if (((char)uVar4 == '\r') || ((uVar4 & 0xff) == 10)) {
        *(uint *)(plVar2 + 6) = uVar4;
        *(undefined1 *)((longlong)plVar2 + 0x15) = 6;
        if (uVar4 == 0) {
          if (*(char *)((longlong)plVar2 + 0x1b) == '\0') {
            pcVar5 = FUN_140026150;
          }
          else {
            pcVar5 = FUN_140025ef0;
          }
          plVar2[0x21] = (longlong)pcVar5;
          goto LAB_14000c042;
        }
        plVar2[0x21] = (longlong)FUN_140025ee0;
      }
      goto LAB_14000bf9e;
    }
    *(undefined1 *)((longlong)plVar2 + 0x15) = 1;
  }
  else {
LAB_14000bf9e:
    if ((param_2 == 0) && (uVar4 != 0)) {
      return uVar4;
    }
  }
LAB_14000c042:
  *(int *)((longlong)param_1 + 0x1c) = *(int *)((longlong)param_1 + 0x1c) + -1;
  *(undefined1 *)((longlong)puVar1 + 0x24) = 1;
  FUN_140027dd0(puVar1[0xc]);
  puVar1[0xc] = 0;
LAB_14000c064:
  FUN_14002cb20(param_1);
  return 0;
}

