import pandas as pd
import numpy as np
import math

from sklearn.linear_model import LinearRegression
from sklearn.metrics import (
    mean_absolute_error,
    mean_squared_error,
    r2_score
)


def generate_forecast(sales_data, forecast_days=7):

    df = pd.DataFrame(sales_data)

    if df.empty:
        return None

    df["sales_date"] = pd.to_datetime(df["sales_date"])
    df["units_sold"] = pd.to_numeric(df["units_sold"])

    df = df.groupby("sales_date", as_index=False)["units_sold"].sum()
    df = df.sort_values("sales_date").reset_index(drop=True)

    if len(df) < 14:
        return None

    first_date = df["sales_date"].min()

    df["day"] = (df["sales_date"] - first_date).dt.days

    X = df[["day"]].to_numpy()
    y = df["units_sold"].to_numpy()

    # Training and Testing Data
    split = int(len(df) * 0.8)

    X_train = X[:split]
    X_test = X[split:]

    y_train = y[:split]
    y_test = y[split:]

    # Train Machine Learning Model
    model = LinearRegression()
    model.fit(X_train, y_train)

    # Model Evaluation
    test_predictions = np.maximum(
        model.predict(X_test), 0
    )

    mae = mean_absolute_error(
        y_test, test_predictions
    )

    rmse = math.sqrt(
        mean_squared_error(y_test, test_predictions)
    )

    r2 = r2_score(y_test, test_predictions)

    # Train Model on Complete Dataset
    model.fit(X, y)

    last_date = df["sales_date"].max()
    last_day = int(df["day"].max())

    future_days = np.arange(
        last_day + 1,
        last_day + forecast_days + 1
    ).reshape(-1, 1)

    predictions = np.maximum(
        model.predict(future_days), 0
    )

    future_dates = pd.date_range(
        start=last_date + pd.Timedelta(days=1),
        periods=forecast_days
    )

    predicted_sales = [
        round(float(value), 2)
        for value in predictions
    ]

    total_demand = math.ceil(sum(predicted_sales))

    return {
        "historical_dates": df["sales_date"].dt.strftime(
            "%Y-%m-%d"
        ).tolist(),

        "historical_sales": df["units_sold"].tolist(),

        "forecast_dates": future_dates.strftime(
            "%Y-%m-%d"
        ).tolist(),

        "predicted_sales": predicted_sales,

        "total_demand": total_demand,

        "average_daily_demand": round(
            total_demand / forecast_days, 2
        ),

        "mae": round(float(mae), 2),

        "rmse": round(float(rmse), 2),

        "r2_score": round(float(r2), 4),

        "training_records": len(df),

        "algorithm": "Linear Regression"
    }