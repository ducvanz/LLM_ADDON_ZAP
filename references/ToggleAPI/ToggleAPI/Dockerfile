FROM mcr.microsoft.com/dotnet/core/sdk:2.1 AS build
WORKDIR /app

COPY *.csproj ./
RUN dotnet restore

COPY . ./
RUN dotnet publish -c Release -o out

# Use SDK image for runtime to have EF tools available
FROM mcr.microsoft.com/dotnet/core/sdk:2.1 AS runtime
WORKDIR /app
# EF tooling builds the project before applying migrations, so the runtime
# image needs the source tree and the restored NuGet packages as well.
COPY --from=build /app/ ./
COPY --from=build /app/out/ ./
COPY --from=build /root/.nuget/packages /root/.nuget/packages

ENV ASPNETCORE_URLS=http://+:5000
EXPOSE 5000

# Install EF tools
RUN dotnet tool install --global dotnet-ef --version 2.1.0
ENV PATH="${PATH}:/root/.dotnet/tools"

ENTRYPOINT ["bash", "-c", "dotnet ef database update --project ToggleAPI.csproj && dotnet ToggleAPI.dll"]
