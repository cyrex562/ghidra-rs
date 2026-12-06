
undefined * day_name(int param_1)

{
  if (param_1 == 7) {
    return &DAT_004040cb;
  }
  if (param_1 < 8) {
    if (param_1 == 6) {
      return &DAT_004040c7;
    }
    if (param_1 < 7) {
      if (param_1 == 5) {
        return &DAT_004040c3;
      }
      if (param_1 < 6) {
        if (param_1 == 4) {
          return &DAT_004040bf;
        }
        if (param_1 < 5) {
          if (param_1 == 3) {
            return &DAT_004040bb;
          }
          if (param_1 < 4) {
            if (param_1 == 2) {
              return &DAT_004040b7;
            }
            if (param_1 < 3) {
              if (param_1 == 0) {
                return &DAT_004040af;
              }
              if (param_1 == 1) {
                return &DAT_004040b3;
              }
            }
          }
        }
      }
    }
  }
  return &DAT_004040cf;
}

