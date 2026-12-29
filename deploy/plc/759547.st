FUNCTION_BLOCK controller
  VAR_INPUT
    switch : BOOL;
    counter : INT;
  END_VAR
  VAR_OUTPUT
    result : INT := 0;
  END_VAR
  VAR_IN_OUT
    flag : BOOL;
  END_VAR
  VAR_INPUT
    max_val : INT;
    min_val : INT;
  END_VAR

  if switch = TRUE THEN
    if flag = FALSE THEN
      if counter < max_val THEN
        counter := counter + 1;
      ELSE
        flag := TRUE;
      END_IF;
    ELSE
      if counter > min_val THEN
        counter := counter - 1;
      ELSE
        flag := FALSE;
      END_IF;
    END_IF;
  END_IF;

  result := counter;
END_FUNCTION_BLOCK

PROGRAM program0
  VAR
    controller0 : controller;
  END_VAR
  VAR
    Input AT %IX0.0 : BOOL := False;
    result AT %QW0 : INT := 0;
  END_VAR
  VAR
    const_100 : INT := 100;
    const_0 : INT := 0;
  END_VAR
  VAR
    valve AT %QX0.0 : BOOL := False;
  END_VAR

  controller0(switch := Input, counter := result, flag := valve, max_val := const_100, min_val := const_0);
  result := controller0.result;
  valve := controller0.flag;
END_PROGRAM


CONFIGURATION Config0

  RESOURCE Res0 ON PLC
    TASK task0(INTERVAL := T#20ms,PRIORITY := 0);
    PROGRAM instance0 WITH task0 : program0;
  END_RESOURCE
END_CONFIGURATION
