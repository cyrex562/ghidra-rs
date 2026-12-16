
void insque(anyopaque *element,__anyopaque pred)

{
  undefined4 uVar1;
  anyopaque *paVar2;
  anyopaque *paVar3;
  
                    /* Unresolved local var: c.search.Node * e@[???] */
  if (pred == (__anyopaque)0x0) {
    *(undefined4 *)element = 0;
    paVar2 = (anyopaque *)0x0;
    paVar3 = element;
  }
  else {
                    /* Unresolved local var: anyopaque * p_ptr@[???]
                       Unresolved local var: c.search.Node * p@[???] */
    uVar1 = *(undefined4 *)pred;
    *(__anyopaque *)(element + 4) = pred;
    *(undefined4 *)element = uVar1;
    *(anyopaque **)pred = element;
    paVar3 = *(anyopaque **)element;
    paVar2 = element;
    if (*(anyopaque **)element == (anyopaque *)0x0) {
      return;
    }
  }
  *(anyopaque **)(paVar3 + 4) = paVar2;
  return;
}

